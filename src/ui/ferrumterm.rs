use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::icons;
use super::terminal::{TerminalTarget, build_ssh_args};
use super::theme::{self, FerrumPalette};
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::event_loop::{EventLoop, Msg, Notifier};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::sync::FairMutex;
use alacritty_terminal::term::Config as TermConfig;
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::tty::{self, Options as PtyOptions, Shell};
use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Color, Element, Font, Length};

const DEFAULT_COLS: usize = 100;
const DEFAULT_LINES: usize = 14;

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
                if let Ok(mut g) = self.title.lock() {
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

/// Snapshot of the visible terminal grid rendered by Iced.
#[derive(Debug, Clone, Default)]
pub struct FerrumTermSnapshot {
    pub lines: Vec<String>,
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
            cell_height: 16,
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

    /// Update the visible grid snapshot from `alacritty_terminal`.
    pub fn refresh_snapshot(&mut self) {
        let term = self.term.lock();
        let grid = term.grid();
        let screen_lines = grid.screen_lines();
        let cols = grid.columns();

        let mut lines = Vec::with_capacity(screen_lines);
        for row in 0..screen_lines {
            let line_idx = Line(row as i32);
            let mut s = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &grid[line_idx][Column(col)];
                s.push(cell.c);
            }
            lines.push(s.trim_end().to_string());
        }

        let cursor = grid.cursor.point;
        let cursor_line = cursor.line.0.max(0) as usize;
        let cursor_col = cursor.column.0;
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

/// Convert an Iced keyboard press event into ANSI/VT bytes for the PTY.
pub fn key_to_bytes(key: &Key, modifiers: Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    // Ctrl+<letter> control codes (Ctrl+A = 0x01 .. Ctrl+Z = 0x1A)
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
    // Prefer PowerShell 7 (`pwsh.exe`) when available, otherwise let ConPTY use default PowerShell.
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let pwsh = dir.join("pwsh.exe");
            if pwsh.is_file() {
                return Some(Shell::new(pwsh.to_string_lossy().into_owned(), Vec::new()));
            }
        }
    }
    Some(Shell::new("powershell.exe".to_string(), Vec::new()))
}

#[cfg(not(windows))]
fn default_local_shell() -> Option<Shell> {
    let sh = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    Some(Shell::new(sh, Vec::new()))
}

/// Messages emitted by the embedded FerrumTerm panel.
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
    view_ferrumterm_inner(term, palette, Some(210.0))
}

/// Render **FerrumTerm** filling its own dedicated native OS window.
pub fn view_ferrumterm_window<'a>(
    term: &'a FerrumTerm,
    palette: FerrumPalette,
) -> Element<'a, FerrumTermMessage> {
    view_ferrumterm_inner(term, palette, None)
}

fn view_ferrumterm_inner<'a>(
    term: &'a FerrumTerm,
    palette: FerrumPalette,
    fixed_height: Option<f32>,
) -> Element<'a, FerrumTermMessage> {
    let term_bg = Color::from_rgb(0.078, 0.086, 0.106); // #14161A crisp dark console surface
    let term_fg = Color::from_rgb(0.898, 0.914, 0.941); // #E5E9F0
    let focus_border = if term.focused {
        palette.accent
    } else {
        palette.border
    };

    let status_badge = if term.snapshot.exited {
        text("Beendet").size(10).color(palette.warning)
    } else if term.focused {
        text("Eingabe aktiv (Esc = Fokus abgeben)")
            .size(10)
            .color(palette.accent)
    } else {
        text("Klicken zum Tippen")
            .size(10)
            .color(palette.text_muted)
    };

    let header = row![
        icons::terminal(13.0, palette.accent),
        text(&term.snapshot.title)
            .size(12)
            .color(palette.text_primary),
        Space::with_width(8),
        status_badge,
        Space::with_width(Length::Fill),
        button(text("Leeren").size(11).color(palette.text_secondary))
            .padding([2, 8])
            .style(theme::ghost_button(palette, false))
            .on_press(FerrumTermMessage::Clear),
        button(text("Neu").size(11).color(palette.text_secondary))
            .padding([2, 8])
            .style(theme::ghost_button(palette, false))
            .on_press(FerrumTermMessage::Restart),
        button(icons::close(13.0, palette.text_secondary))
            .padding([2, 6])
            .style(theme::ghost_button(palette, false))
            .on_press(FerrumTermMessage::Close),
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .padding([4, 10]);

    let mut content = column![].spacing(1).padding([6, 10]);
    for (idx, line) in term.snapshot.lines.iter().enumerate() {
        let display = if idx == term.snapshot.cursor_line && !term.snapshot.exited {
            let mut out = line.clone();
            out.push('▌');
            out
        } else if line.is_empty() {
            " ".to_string()
        } else {
            line.clone()
        };
        content = content.push(text(display).size(12).font(Font::MONOSPACE).color(term_fg));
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
        .style(move |_| container::Style {
            background: Some(Background::Color(term_bg)),
            text_color: Some(term_fg),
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
        .style(move |_| theme::hairline(palette));

    let root_height = match fixed_height {
        Some(_) => Length::Shrink,
        None => Length::Fill,
    };

    container(column![header, divider, screen].height(root_height))
        .width(Length::Fill)
        .height(root_height)
        .style(move |_| container::Style {
            background: Some(Background::Color(palette.bg_header)),
            border: Border {
                color: if fixed_height.is_some() {
                    focus_border
                } else {
                    palette.border
                },
                width: if fixed_height.is_some() { 1.0 } else { 0.0 },
                radius: if fixed_height.is_some() {
                    6.0.into()
                } else {
                    0.0.into()
                },
            },
            text_color: Some(palette.text_primary),
            ..Default::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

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
