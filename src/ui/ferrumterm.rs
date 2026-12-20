use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::event_loop::{EventLoop, Msg, Notifier};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::sync::FairMutex;
use alacritty_terminal::term::Config as TermConfig;
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::tty::{self, Options as PtyOptions, Shell};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, NamedColor};
use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use iced::widget::text::Span;
use iced::widget::{Space, button, column, container, rich_text, row, scrollable, span, text};
use iced::{Alignment, Background, Border, Color, Element, Font, Length};

use super::icons;
use super::terminal::{TerminalTarget, build_ssh_args};
use super::theme::{self, FerrumPalette};

const DEFAULT_COLS: usize = 110;
const DEFAULT_LINES: usize = 30;

// Refined dark terminal surface tokens (cohesive with Ferrum-Blau)
const TERM_BG: Color = Color::from_rgb(0.082, 0.090, 0.110); // #15171C
const TERM_BAR_BG: Color = Color::from_rgb(0.110, 0.122, 0.149); // #1C1F26
const TERM_BORDER: Color = Color::from_rgb(0.184, 0.204, 0.247); // #2F343F
const TERM_FG: Color = Color::from_rgb(0.898, 0.914, 0.941); // #E5E9F0
const TERM_MUTED: Color = Color::from_rgb(0.565, 0.604, 0.667); // #909AAA
const TERM_ACCENT: Color = Color::from_rgb(0.357, 0.580, 0.784); // #5B94C8 Ferrum-Blau

/// Shared event bridge from `alacritty_terminal`'s PTY thread into FerrumFS UI.
#[derive(Clone)]
struct TermEventBridge {
    title: Arc<Mutex<Option<String>>>,
    exited: Arc<Mutex<bool>>,
    dirty: Arc<Mutex<bool>>,
}

impl EventListener for TermEventBridge {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(t) => {
                // Ignore noisy Windows executable path titles emitted by PowerShell/ConPTY
                if !looks_like_exe_path(&t)
                    && let Ok(mut g) = self.title.lock()
                {
                    *g = Some(t);
                }
                if let Ok(mut d) = self.dirty.lock() {
                    *d = true;
                }
            }
            Event::Wakeup => {
                if let Ok(mut d) = self.dirty.lock() {
                    *d = true;
                }
            }
            Event::Exit | Event::ChildExit(_) => {
                if let Ok(mut e) = self.exited.lock() {
                    *e = true;
                }
                if let Ok(mut d) = self.dirty.lock() {
                    *d = true;
                }
            }
            _ => {}
        }
    }
}

fn looks_like_exe_path(title: &str) -> bool {
    let lower = title.trim().to_ascii_lowercase();
    (lower.contains(":\\") || lower.starts_with('/'))
        && (lower.ends_with(".exe") || lower.ends_with("pwsh") || lower.ends_with("powershell"))
}

/// One contiguous run of terminal text sharing the same foreground color.
#[derive(Debug, Clone)]
pub struct StyledRun {
    pub text: String,
    pub color: Color,
}

/// Snapshot of the visible terminal grid rendered by Iced with ANSI colors.
#[derive(Debug, Clone, Default)]
pub struct FerrumTermSnapshot {
    pub lines: Vec<Vec<StyledRun>>,
    pub cursor_line: usize,
    pub cursor_col: usize,
    pub title: String,
    pub exited: bool,
}

/// Embedded single-binary **FerrumTerm** instance powered by `alacritty_terminal` (ConPTY/PTY).
pub struct FerrumTerm {
    term: Arc<FairMutex<Term<TermEventBridge>>>,
    notifier: Notifier,
    bridge: TermEventBridge,
    pub label: String,
    pub focused: bool,
    pub snapshot: FerrumTermSnapshot,
    cols: usize,
    lines: usize,
}

impl FerrumTerm {
    /// Spawn a new embedded FerrumTerm session for a local directory or remote SSH target.
    pub fn spawn(target: &TerminalTarget) -> Result<Self, String> {
        let (shell, working_directory, label) = match target {
            TerminalTarget::Local { path } => (
                default_local_shell(),
                Some(PathBuf::from(path)),
                format!("FerrumTerm — {path}"),
            ),
            TerminalTarget::RemoteSsh {
                host,
                port,
                username,
                remote_path,
            } => {
                let mut ssh_args = build_ssh_args(host, *port, username, remote_path);
                let prog = ssh_args.remove(0);
                let host_label = if username.is_empty() {
                    host.clone()
                } else {
                    format!("{username}@{host}")
                };
                (
                    Some(Shell::new(prog, ssh_args)),
                    None,
                    format!("FerrumTerm SSH — {host_label}"),
                )
            }
        };

        let pty_opts = PtyOptions {
            shell,
            working_directory,
            drain_on_exit: true,
            ..PtyOptions::default()
        };

        let window_size = WindowSize {
            num_lines: DEFAULT_LINES as u16,
            num_cols: DEFAULT_COLS as u16,
            cell_width: 8,
            cell_height: 18,
        };

        let pty = tty::new(&pty_opts, window_size, 0)
            .map_err(|e| format!("FerrumTerm PTY-Fehler: {e}"))?;

        let bridge = TermEventBridge {
            title: Arc::new(Mutex::new(None)),
            exited: Arc::new(Mutex::new(false)),
            dirty: Arc::new(Mutex::new(true)),
        };

        let term_size = TermSize::new(DEFAULT_COLS, DEFAULT_LINES);
        let term = Arc::new(FairMutex::new(Term::new(
            TermConfig::default(),
            &term_size,
            bridge.clone(),
        )));

        let event_loop = EventLoop::new(term.clone(), bridge.clone(), pty, false, false)
            .map_err(|e| format!("FerrumTerm EventLoop-Fehler: {e}"))?;
        let notifier = Notifier(event_loop.channel());
        let _io_thread = event_loop.spawn();

        let mut instance = Self {
            term,
            notifier,
            bridge,
            label,
            focused: true,
            snapshot: FerrumTermSnapshot::default(),
            cols: DEFAULT_COLS,
            lines: DEFAULT_LINES,
        };
        instance.refresh_snapshot();
        Ok(instance)
    }

    /// Forward raw UTF-8 bytes to the running PTY/ConPTY.
    pub fn send_bytes(&self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            let _ = self.notifier.0.send(Msg::Input(bytes.into()));
        }
    }

    /// Handle an Iced key press and forward it to the PTY if mapped.
    pub fn handle_key(&self, key: &Key, modifiers: Modifiers) -> bool {
        let app_cursor = self.term.lock().mode().contains(TermMode::APP_CURSOR);
        if let Some(bytes) = key_to_bytes(key, modifiers, app_cursor) {
            self.send_bytes(bytes);
            true
        } else {
            false
        }
    }

    /// Update the visible grid snapshot from `alacritty_terminal` preserving ANSI foreground colors.
    pub fn refresh_snapshot(&mut self) {
        let term = self.term.lock();
        let grid = term.grid();
        let screen_lines = grid.screen_lines();
        let cols = grid.columns();

        // Find last non-empty row so we don't pad with dozens of useless blank lines
        let cursor = grid.cursor.point;
        let cursor_line = cursor.line.0.max(0) as usize;
        let cursor_col = cursor.column.0;

        let mut lines = Vec::with_capacity(screen_lines);
        for row in 0..screen_lines {
            let line_idx = Line(row as i32);
            let mut last_non_space = 0usize;
            for col in (0..cols).rev() {
                if grid[line_idx][Column(col)].c != ' ' {
                    last_non_space = col + 1;
                    break;
                }
            }
            let effective_end = if row == cursor_line {
                last_non_space.max(cursor_col)
            } else {
                last_non_space
            };

            let mut runs: Vec<StyledRun> = Vec::new();
            for col in 0..effective_end {
                let cell = &grid[line_idx][Column(col)];
                let color = ansi_to_color(cell.fg);
                if let Some(last) = runs.last_mut()
                    && last.color == color
                {
                    last.text.push(cell.c);
                } else {
                    runs.push(StyledRun {
                        text: cell.c.to_string(),
                        color,
                    });
                }
            }
            lines.push(runs);
        }
        drop(term);

        let title = self
            .bridge
            .title
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| self.label.clone());
        let exited = self.bridge.exited.lock().map(|g| *g).unwrap_or(false);
        if let Ok(mut d) = self.bridge.dirty.lock() {
            *d = false;
        }

        self.snapshot = FerrumTermSnapshot {
            lines,
            cursor_line,
            cursor_col,
            title,
            exited,
        };
    }

    /// Clear scrollback and screen via ANSI escape sequence.
    pub fn clear(&self) {
        self.send_bytes(b"\x0c".to_vec());
    }

    /// Current terminal grid dimensions.
    pub fn dimensions(&self) -> (usize, usize) {
        (self.cols, self.lines)
    }
}

impl Drop for FerrumTerm {
    fn drop(&mut self) {
        let _ = self.notifier.0.send(Msg::Shutdown);
    }
}

fn ansi_to_color(c: AnsiColor) -> Color {
    match c {
        AnsiColor::Spec(rgb) => Color::from_rgb8(rgb.r, rgb.g, rgb.b),
        AnsiColor::Named(named) => match named {
            NamedColor::Black => Color::from_rgb8(0x28, 0x2C, 0x34),
            NamedColor::Red | NamedColor::DimRed => Color::from_rgb8(0xE0, 0x6C, 0x75),
            NamedColor::Green | NamedColor::DimGreen => Color::from_rgb8(0x98, 0xC3, 0x79),
            NamedColor::Yellow | NamedColor::DimYellow => Color::from_rgb8(0xE5, 0xC0, 0x7B),
            NamedColor::Blue | NamedColor::DimBlue => Color::from_rgb8(0x61, 0xAF, 0xEF),
            NamedColor::Magenta | NamedColor::DimMagenta => Color::from_rgb8(0xC6, 0x78, 0xDD),
            NamedColor::Cyan | NamedColor::DimCyan => Color::from_rgb8(0x56, 0xB6, 0xC2),
            NamedColor::White | NamedColor::DimWhite => Color::from_rgb8(0xAB, 0xB2, 0xBF),
            NamedColor::BrightBlack | NamedColor::DimBlack => Color::from_rgb8(0x5C, 0x63, 0x70),
            NamedColor::BrightRed => Color::from_rgb8(0xF0, 0x7F, 0x88),
            NamedColor::BrightGreen => Color::from_rgb8(0xA9, 0xD1, 0x8E),
            NamedColor::BrightYellow => Color::from_rgb8(0xF0, 0xD0, 0x8C),
            NamedColor::BrightBlue => Color::from_rgb8(0x74, 0xBF, 0xFA),
            NamedColor::BrightMagenta => Color::from_rgb8(0xD3, 0x8E, 0xE8),
            NamedColor::BrightCyan => Color::from_rgb8(0x69, 0xC8, 0xD4),
            NamedColor::BrightWhite => Color::from_rgb8(0xE6, 0xEA, 0xF0),
            NamedColor::Foreground | NamedColor::BrightForeground | NamedColor::DimForeground => {
                TERM_FG
            }
            _ => TERM_FG,
        },
        AnsiColor::Indexed(idx) => xterm_256_color(idx),
    }
}

fn xterm_256_color(idx: u8) -> Color {
    match idx {
        0..=15 => ansi_to_color(AnsiColor::Named(match idx {
            0 => NamedColor::Black,
            1 => NamedColor::Red,
            2 => NamedColor::Green,
            3 => NamedColor::Yellow,
            4 => NamedColor::Blue,
            5 => NamedColor::Magenta,
            6 => NamedColor::Cyan,
            7 => NamedColor::White,
            8 => NamedColor::BrightBlack,
            9 => NamedColor::BrightRed,
            10 => NamedColor::BrightGreen,
            11 => NamedColor::BrightYellow,
            12 => NamedColor::BrightBlue,
            13 => NamedColor::BrightMagenta,
            14 => NamedColor::BrightCyan,
            _ => NamedColor::BrightWhite,
        })),
        16..=231 => {
            let n = idx - 16;
            let r = (n / 36) % 6;
            let g = (n / 6) % 6;
            let b = n % 6;
            let to_u8 = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            Color::from_rgb8(to_u8(r), to_u8(g), to_u8(b))
        }
        232..=255 => {
            let v = 8 + (idx - 232) * 10;
            Color::from_rgb8(v, v, v)
        }
    }
}

/// Convert an Iced keyboard press event into ANSI/VT bytes for the PTY.
pub fn key_to_bytes(key: &Key, modifiers: Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    if modifiers.control()
        && let Key::Character(c) = key
    {
        let ch = c.chars().next()?;
        if ch.is_ascii_alphabetic() {
            let code = (ch.to_ascii_lowercase() as u8) - b'a' + 1;
            return Some(vec![code]);
        }
        return match ch {
            '[' => Some(vec![0x1b]),
            '\\' => Some(vec![0x1c]),
            ']' => Some(vec![0x1d]),
            _ => None,
        };
    }

    match key {
        Key::Named(Named::Enter) => Some(vec![b'\r']),
        Key::Named(Named::Backspace) => Some(vec![0x7f]),
        Key::Named(Named::Tab) => {
            if modifiers.shift() {
                Some(b"\x1b[Z".to_vec())
            } else {
                Some(vec![b'\t'])
            }
        }
        Key::Named(Named::Escape) => Some(vec![0x1b]),
        Key::Named(Named::Space) => Some(vec![b' ']),
        Key::Named(Named::ArrowUp) => Some(if app_cursor {
            b"\x1bOA".to_vec()
        } else {
            b"\x1b[A".to_vec()
        }),
        Key::Named(Named::ArrowDown) => Some(if app_cursor {
            b"\x1bOB".to_vec()
        } else {
            b"\x1b[B".to_vec()
        }),
        Key::Named(Named::ArrowRight) => Some(if app_cursor {
            b"\x1bOC".to_vec()
        } else {
            b"\x1b[C".to_vec()
        }),
        Key::Named(Named::ArrowLeft) => Some(if app_cursor {
            b"\x1bOD".to_vec()
        } else {
            b"\x1b[D".to_vec()
        }),
        Key::Named(Named::Home) => Some(b"\x1b[H".to_vec()),
        Key::Named(Named::End) => Some(b"\x1b[F".to_vec()),
        Key::Named(Named::Delete) => Some(b"\x1b[3~".to_vec()),
        Key::Named(Named::PageUp) => Some(b"\x1b[5~".to_vec()),
        Key::Named(Named::PageDown) => Some(b"\x1b[6~".to_vec()),
        Key::Character(s) => {
            if modifiers.alt() {
                let mut v = vec![0x1b];
                v.extend_from_slice(s.as_bytes());
                Some(v)
            } else {
                Some(s.as_bytes().to_vec())
            }
        }
        _ => None,
    }
}

#[cfg(windows)]
fn default_local_shell() -> Option<Shell> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let pwsh = dir.join("pwsh.exe");
            if pwsh.is_file() {
                return Some(Shell::new(
                    pwsh.to_string_lossy().into_owned(),
                    vec!["-NoLogo".into()],
                ));
            }
        }
    }
    Some(Shell::new(
        "powershell.exe".to_string(),
        vec!["-NoLogo".into()],
    ))
}

#[cfg(not(windows))]
fn default_local_shell() -> Option<Shell> {
    let sh = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    Some(Shell::new(sh, Vec::new()))
}

/// Messages emitted by the embedded FerrumTerm panel/window.
#[derive(Debug, Clone)]
pub enum FerrumTermMessage {
    Focus,
    Clear,
    Restart,
    Close,
}

/// Render the embedded **FerrumTerm** panel inside FerrumFS.
pub fn view_ferrumterm<'a>(
    term: &'a FerrumTerm,
    palette: FerrumPalette,
) -> Element<'a, FerrumTermMessage> {
    view_ferrumterm_inner(term, palette, Some(220.0))
}

/// Render **FerrumTerm** filling its own dedicated native OS window with cohesive dark chrome.
pub fn view_ferrumterm_window<'a>(
    term: &'a FerrumTerm,
    palette: FerrumPalette,
) -> Element<'a, FerrumTermMessage> {
    view_ferrumterm_inner(term, palette, None)
}

fn dark_ghost_button() -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.18, 0.20, 0.25),
            _ => Color::TRANSPARENT,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: TERM_MUTED,
            border: Border {
                radius: 5.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

fn view_ferrumterm_inner<'a>(
    term: &'a FerrumTerm,
    palette: FerrumPalette,
    fixed_height: Option<f32>,
) -> Element<'a, FerrumTermMessage> {
    let is_standalone = fixed_height.is_none();

    let status_pill: Element<'a, FerrumTermMessage> = if term.snapshot.exited {
        text("Sitzung beendet")
            .size(11)
            .color(Color::from_rgb(0.90, 0.67, 0.27))
            .into()
    } else if !is_standalone && term.focused {
        text("Aktiv").size(11).color(TERM_ACCENT).into()
    } else {
        Space::with_width(0).into()
    };

    let header_bar = container(
        row![
            icons::terminal(14.0, TERM_ACCENT),
            text(&term.snapshot.title).size(12).color(TERM_FG),
            Space::with_width(8),
            status_pill,
            Space::with_width(Length::Fill),
            button(text("Leeren").size(11).color(TERM_MUTED))
                .padding([3, 10])
                .style(dark_ghost_button())
                .on_press(FerrumTermMessage::Clear),
            button(text("Neu starten").size(11).color(TERM_MUTED))
                .padding([3, 10])
                .style(dark_ghost_button())
                .on_press(FerrumTermMessage::Restart),
            if !is_standalone {
                Element::from(
                    button(icons::close(13.0, TERM_MUTED))
                        .padding([3, 6])
                        .style(dark_ghost_button())
                        .on_press(FerrumTermMessage::Close),
                )
            } else {
                Space::with_width(0).into()
            },
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([7, 14])
    .width(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(TERM_BAR_BG)),
        text_color: Some(TERM_FG),
        ..Default::default()
    });

    let mut content = column![].spacing(2).padding([12, 16]);
    for (idx, runs) in term.snapshot.lines.iter().enumerate() {
        let mut spans: Vec<Span<'a, FerrumTermMessage>> = Vec::with_capacity(runs.len() + 1);
        for run in runs {
            spans.push(span(run.text.as_str()).color(run.color));
        }
        if idx == term.snapshot.cursor_line && !term.snapshot.exited {
            spans.push(span(" ▌").color(TERM_ACCENT));
        }
        if spans.is_empty() {
            spans.push(span(" ").color(TERM_FG));
        }
        content = content.push(
            rich_text(spans)
                .size(13.5)
                .font(Font::MONOSPACE)
                .line_height(1.3),
        );
    }

    let scroll_height = match fixed_height {
        Some(h) => Length::Fixed(h),
        None => Length::Fill,
    };

    let screen = button(
        container(
            scrollable(content)
                .width(Length::Fill)
                .height(scroll_height),
        )
        .width(Length::Fill)
        .height(scroll_height)
        .style(|_| container::Style {
            background: Some(Background::Color(TERM_BG)),
            text_color: Some(TERM_FG),
            ..Default::default()
        }),
    )
    .padding(0)
    .width(Length::Fill)
    .height(scroll_height)
    .style(|_, _| button::Style {
        background: None,
        ..Default::default()
    })
    .on_press(FerrumTermMessage::Focus);

    let divider = container(Space::with_height(Length::Fixed(1.0)))
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(TERM_BORDER)),
            ..Default::default()
        });

    let root_height = match fixed_height {
        Some(_) => Length::Shrink,
        None => Length::Fill,
    };

    let border_color = if is_standalone {
        TERM_BORDER
    } else if term.focused {
        palette.accent
    } else {
        TERM_BORDER
    };

    let _ = theme::hairline;

    let body: Element<'a, FerrumTermMessage> = if is_standalone {
        screen.into()
    } else {
        column![header_bar, divider, screen]
            .height(root_height)
            .into()
    };

    container(body)
        .width(Length::Fill)
        .height(root_height)
        .style(move |_| container::Style {
            background: Some(Background::Color(TERM_BG)),
            border: Border {
                color: border_color,
                width: if is_standalone { 0.0 } else { 1.0 },
                radius: if is_standalone {
                    0.0.into()
                } else {
                    6.0.into()
                },
            },
            text_color: Some(TERM_FG),
            ..Default::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_looks_like_exe_path() {
        assert!(looks_like_exe_path(
            r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.7.1.0_x64__8wekyb3d8bbwe\pwsh.exe"
        ));
        assert!(!looks_like_exe_path("FerrumTerm — E:\\gemini\\FerrumFS"));
        assert!(!looks_like_exe_path("deploy@prod: /var/www"));
    }

    #[test]
    fn test_key_to_bytes_basic_and_ctrl() {
        let none = Modifiers::empty();
        assert_eq!(
            key_to_bytes(&Key::Named(Named::Enter), none, false),
            Some(vec![b'\r'])
        );
        assert_eq!(
            key_to_bytes(&Key::Named(Named::Backspace), none, false),
            Some(vec![0x7f])
        );
        assert_eq!(
            key_to_bytes(&Key::Named(Named::ArrowUp), none, false),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            key_to_bytes(&Key::Named(Named::ArrowUp), none, true),
            Some(b"\x1bOA".to_vec())
        );
        assert_eq!(
            key_to_bytes(&Key::Character("c".into()), Modifiers::CTRL, false),
            Some(vec![0x03])
        );
        assert_eq!(
            key_to_bytes(&Key::Character("a".into()), none, false),
            Some(b"a".to_vec())
        );
    }
}
