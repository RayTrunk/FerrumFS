use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use serde::{Deserialize, Serialize};

/// Runtime-switchable keyboard shortcut profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum KeymapProfile {
    /// Classic dual-pane Commander profile (`Tab`, `F5`–`F8`, `Del`).
    #[default]
    Commander,
    /// Modern Desktop / Apple HIG profile (`Cmd/Ctrl+C/V/K`, `Enter`, `Backspace`).
    Desktop,
}

impl KeymapProfile {
    pub fn toggle(self) -> Self {
        match self {
            KeymapProfile::Commander => KeymapProfile::Desktop,
            KeymapProfile::Desktop => KeymapProfile::Commander,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            KeymapProfile::Commander => "Commander (F5–F8)",
            KeymapProfile::Desktop => "Desktop (HIG)",
        }
    }
}

/// High-level semantic actions triggered by keyboard shortcuts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutAction {
    SwitchPane,
    CopySelection,
    MoveSelection,
    PasteClipboard,
    NewFolder,
    DeleteSelection,
    OpenQuickConnect,
    LockVault,
    RefreshPane,
    NavigateUp,
    ToggleDrawer,
}

/// Resolve a keyboard press event according to the active `KeymapProfile`.
pub fn resolve_shortcut(
    profile: KeymapProfile,
    key: &Key,
    modifiers: Modifiers,
) -> Option<ShortcutAction> {
    let cmd = modifiers.command();

    // Shared quick actions available in both profiles
    if cmd && let Key::Character(c) = key {
        match c.as_str().to_ascii_lowercase().as_str() {
            "k" => return Some(ShortcutAction::OpenQuickConnect),
            "l" => return Some(ShortcutAction::LockVault),
            "r" => return Some(ShortcutAction::RefreshPane),
            "j" => return Some(ShortcutAction::ToggleDrawer),
            _ => {}
        }
    }

    match profile {
        KeymapProfile::Commander => match key {
            Key::Named(Named::Tab) => Some(ShortcutAction::SwitchPane),
            Key::Named(Named::F5) => Some(ShortcutAction::CopySelection),
            Key::Named(Named::F6) => Some(ShortcutAction::MoveSelection),
            Key::Named(Named::F7) => Some(ShortcutAction::NewFolder),
            Key::Named(Named::F8) | Key::Named(Named::Delete) => {
                Some(ShortcutAction::DeleteSelection)
            }
            Key::Named(Named::Backspace) => Some(ShortcutAction::NavigateUp),
            Key::Named(Named::F2) => Some(ShortcutAction::RefreshPane),
            _ => None,
        },
        KeymapProfile::Desktop => {
            if cmd {
                if let Key::Character(c) = key {
                    return match c.as_str().to_ascii_lowercase().as_str() {
                        "c" => Some(ShortcutAction::CopySelection),
                        "v" => Some(ShortcutAction::PasteClipboard),
                        "n" if modifiers.shift() => Some(ShortcutAction::NewFolder),
                        _ => None,
                    };
                }
                if matches!(key, Key::Named(Named::Backspace)) {
                    return Some(ShortcutAction::DeleteSelection);
                }
                if matches!(key, Key::Named(Named::ArrowUp)) {
                    return Some(ShortcutAction::NavigateUp);
                }
            }
            match key {
                Key::Named(Named::Tab) => Some(ShortcutAction::SwitchPane),
                Key::Named(Named::Delete) => Some(ShortcutAction::DeleteSelection),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commander_shortcuts() {
        let none = Modifiers::empty();
        assert_eq!(
            resolve_shortcut(KeymapProfile::Commander, &Key::Named(Named::Tab), none),
            Some(ShortcutAction::SwitchPane)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Commander, &Key::Named(Named::F5), none),
            Some(ShortcutAction::CopySelection)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Commander, &Key::Named(Named::F6), none),
            Some(ShortcutAction::MoveSelection)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Commander, &Key::Named(Named::F7), none),
            Some(ShortcutAction::NewFolder)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Commander, &Key::Named(Named::F8), none),
            Some(ShortcutAction::DeleteSelection)
        );
    }

    #[test]
    fn test_desktop_shortcuts() {
        let cmd = Modifiers::COMMAND;
        assert_eq!(
            resolve_shortcut(KeymapProfile::Desktop, &Key::Character("c".into()), cmd),
            Some(ShortcutAction::CopySelection)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Desktop, &Key::Character("v".into()), cmd),
            Some(ShortcutAction::PasteClipboard)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Desktop, &Key::Character("k".into()), cmd),
            Some(ShortcutAction::OpenQuickConnect)
        );
        assert_eq!(
            resolve_shortcut(KeymapProfile::Commander, &Key::Character("k".into()), cmd),
            Some(ShortcutAction::OpenQuickConnect)
        );
    }
}
