use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::widget::{
    Space, button, column, container, pick_list, row, scrollable, stack, text, text_input,
};
use iced::{Alignment, Element, Font, Length, Subscription, Task, Theme, keyboard, time};
use tokio::sync::{Mutex as TokioMutex, broadcast, mpsc, oneshot};

use zeroize::Zeroizing;

use super::drawer::{self, ConflictDialogMessage, ConflictDialogState, DrawerMessage};
use super::i18n::Language;
use super::icons;
use super::keymap::{self, KeymapProfile, ShortcutAction};
use super::panes::{self, ConnectionLabel, PaneId, PaneMessage, PaneState};
use super::terminal::{TerminalTarget, open_terminal};
use super::theme::{self, FerrumPalette, ListFontSize, ThemeMode};
use serde::{Deserialize, Serialize};

/// Persisted non-secret UI preferences stored in the user's config directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct UiSettings {
    lang: Language,
    theme_mode: ThemeMode,
    keymap: KeymapProfile,
    zebra_rows: bool,
    font_size: ListFontSize,
}

impl UiSettings {
    fn path() -> Option<PathBuf> {
        #[cfg(windows)]
        let base = std::env::var_os("APPDATA").map(PathBuf::from);
        #[cfg(not(windows))]
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        base.map(|dir| dir.join("ferrumfs").join("settings.json"))
    }

    fn load() -> Self {
        let Some(path) = Self::path() else {
            return Self::default();
        };
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self) {
        let Some(path) = Self::path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}
use crate::core::import::{
    ConflictResolution, ImportItemStatus, ImportPlan, ImportWarning, commit_import,
    parse_filezilla_xml, parse_winscp_ini, plan_import,
};
use crate::core::transfer::{
    BatchId, ConflictDecision, ConflictPrompt, TransferEndpoint, TransferId, TransferQueue,
    TransferQueueConfig, TransferSnapshot,
};
use crate::core::update::{self, UpdateCheck, UpdateInfo};
use crate::core::vault::{
    AuthMethod, Bookmark, KdfParams, LockReason, SecretString, VaultEvent, VaultSession,
    spawn_lock_watchdog,
};
use crate::core::vfs::{
    ConnectionRegistry, Entry, FileSystem, FtpConfig, FtpFs, FtpTlsMode, LocalFs, Protocol,
    S3Config, S3Fs, SftpConfig, SftpFs, SshAuth, VfsPath, WebDavAuth, WebDavConfig, WebDavFs,
    sftp::tofu_host_key_policy,
};

/// Active modal overlay shown above the dual-pane workspace.
/// Secret fields are stored in `Zeroizing<String>` and redacted in `Debug`.
#[derive(Clone)]
pub enum ActiveModal {
    None,
    NewFolder {
        pane: PaneId,
        name: String,
    },
    QuickConnect {
        protocol: QuickProtocol,
        host: String,
        port: String,
        username: String,
        password: Zeroizing<String>,
        bucket_or_path: String,
        error: Option<String>,
    },
    Vault {
        path: String,
        passphrase: Zeroizing<String>,
        creating: bool,
        auto_lock_mins: u32,
        error: Option<String>,
    },
    Import {
        source_label: String,
        warnings: Vec<ImportWarning>,
        plan: ImportPlan,
        error: Option<String>,
    },
    Settings,
    About,
    ContextMenu {
        pane: PaneId,
        index: usize,
        name: String,
        path: String,
        is_dir: bool,
        is_local: bool,
    },
}

impl std::fmt::Debug for ActiveModal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActiveModal::None => f.write_str("None"),
            ActiveModal::NewFolder { pane, name } => f
                .debug_struct("NewFolder")
                .field("pane", pane)
                .field("name", name)
                .finish(),
            ActiveModal::QuickConnect {
                protocol,
                host,
                port,
                username,
                ..
            } => f
                .debug_struct("QuickConnect")
                .field("protocol", protocol)
                .field("host", host)
                .field("port", port)
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            ActiveModal::Vault {
                path,
                creating,
                auto_lock_mins,
                ..
            } => f
                .debug_struct("Vault")
                .field("path", path)
                .field("passphrase", &"[REDACTED]")
                .field("creating", creating)
                .field("auto_lock_mins", auto_lock_mins)
                .finish(),
            ActiveModal::Import { source_label, .. } => f
                .debug_struct("Import")
                .field("source_label", source_label)
                .finish(),
            ActiveModal::Settings => f.write_str("Settings"),
            ActiveModal::About => f.write_str("About"),
            ActiveModal::ContextMenu { name, .. } => {
                f.debug_struct("ContextMenu").field("name", name).finish()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickProtocol {
    Sftp,
    Ftp,
    FtpsExplicit,
    FtpsImplicit,
    WebDavs,
    WebDav,
    S3,
}

impl QuickProtocol {
    pub const ALL: [QuickProtocol; 7] = [
        QuickProtocol::Sftp,
        QuickProtocol::Ftp,
        QuickProtocol::FtpsExplicit,
        QuickProtocol::FtpsImplicit,
        QuickProtocol::WebDavs,
        QuickProtocol::WebDav,
        QuickProtocol::S3,
    ];

    pub fn to_protocol(self) -> Protocol {
        match self {
            QuickProtocol::Sftp => Protocol::Sftp,
            QuickProtocol::Ftp => Protocol::Ftp,
            QuickProtocol::FtpsExplicit => Protocol::FtpsExplicit,
            QuickProtocol::FtpsImplicit => Protocol::FtpsImplicit,
            QuickProtocol::WebDavs => Protocol::WebDavs,
            QuickProtocol::WebDav => Protocol::WebDav,
            QuickProtocol::S3 => Protocol::S3,
        }
    }
}

impl std::fmt::Display for QuickProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            QuickProtocol::Sftp => "SFTP (SSH)",
            QuickProtocol::Ftp => "FTP",
            QuickProtocol::FtpsExplicit => "FTPS (Explicit TLS)",
            QuickProtocol::FtpsImplicit => "FTPS (Implicit TLS)",
            QuickProtocol::WebDavs => "WebDAVS (HTTPS)",
            QuickProtocol::WebDav => "WebDAV (HTTP)",
            QuickProtocol::S3 => "S3-kompatibel",
        };
        f.write_str(s)
    }
}

/// Payload returned after a successful Quick-Connect handshake.
#[derive(Clone)]
pub struct QuickConnectResult {
    pub pane: PaneId,
    pub title: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub fs: Arc<dyn FileSystem>,
    pub initial_path: VfsPath,
}

/// Complete Elm-architecture messages for `FerrumApp`.
#[derive(Clone)]
pub enum Message {
    Pane(PaneMessage),
    Drawer(DrawerMessage),
    Conflict(ConflictDialogMessage),
    KeyPressed(keyboard::Key, keyboard::Modifiers),
    ToggleTheme,
    ToggleKeymap,
    ToggleZebraRows,
    SetFontSize(ListFontSize),
    SetLanguage(Language),
    CopySelection,
    MoveSelection,
    OpenQuickConnect,
    OpenSettings,
    OpenAbout,
    SetThemeMode(ThemeMode),
    CloseModal,
    // New folder modal
    NewFolderNameChanged(String),
    NewFolderConfirm,
    // Quick-connect modal
    QuickProtocolChanged(QuickProtocol),
    QuickHostChanged(String),
    QuickPortChanged(String),
    QuickUserChanged(String),
    QuickPassChanged(String),
    QuickPathChanged(String),
    QuickConnectSubmit,
    QuickConnectFinished(Result<QuickConnectResult, String>),
    // Vault modal
    OpenVaultModal,
    LockVaultNow,
    VaultPathChanged(String),
    VaultPassChanged(String),
    VaultToggleCreate(bool),
    VaultAutoLockChanged(u32),
    VaultSubmit,
    VaultActionFinished(Result<String, String>),
    VaultLockedEvent(LockReason),
    // Import modal
    StartImportFileZilla,
    StartImportWinScp,
    ImportActionCycle(usize),
    ImportCommit,
    ImportCommitFinished(Result<String, String>),
    // Async filesystem results
    DirLoaded(PaneId, VfsPath, Result<(Vec<Entry>, Vec<VfsPath>), String>),
    FsOpFinished(PaneId, Result<String, String>),
    // Bookmarks sidebar
    ToggleBookmarks,
    BookmarksLoaded(Vec<Bookmark>),
    ConnectBookmark(uuid::Uuid),
    // Context menu actions
    ContextOpen,
    ContextOpenWith,
    ContextReveal,
    ContextCopyPath,
    // Updater
    UpdateRepoChanged(String),
    CheckForUpdates,
    UpdateCheckFinished(Result<UpdateCheck, String>),
    InstallUpdate,
    UpdateInstallFinished(Result<String, String>),
    // Periodic transfer & conflict polling
    PollTick,
    PollSnapshot {
        jobs: Vec<TransferSnapshot>,
        locked_event: Option<LockReason>,
        conflict: Option<Arc<std::sync::Mutex<Option<ConflictPrompt>>>>,
    },
    DismissStatus,
}

/// UI state for the GitHub release updater.
#[derive(Debug, Clone, Default)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(UpdateInfo),
    Downloading,
    Installed(String),
    Error(String),
}

/// Top-level Iced application state.
pub struct FerrumApp {
    registry: Arc<ConnectionRegistry>,
    vault: Arc<VaultSession>,
    vault_events: Arc<TokioMutex<broadcast::Receiver<VaultEvent>>>,
    conflict_rx: Arc<TokioMutex<Option<mpsc::Receiver<ConflictPrompt>>>>,
    transfers: TransferQueue,
    left: PaneState,
    right: PaneState,
    active_pane: PaneId,
    theme_mode: ThemeMode,
    system_dark: bool,
    keymap: KeymapProfile,
    zebra_rows: bool,
    font_size: ListFontSize,
    lang: Language,
    drawer_expanded: bool,
    show_bookmarks: bool,
    bookmarks: Vec<Bookmark>,
    transfer_jobs: Vec<TransferSnapshot>,
    pending_conflicts: HashMap<TransferId, oneshot::Sender<ConflictDecision>>,
    active_conflict: Option<(TransferId, ConflictDialogState)>,
    modal: ActiveModal,
    vault_unlocked: bool,
    status_toast: Option<String>,
    update_repo: String,
    update_status: UpdateStatus,
    _watchdog: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Message::QuickPassChanged(_) | Message::VaultPassChanged(_) => {
                f.write_str("PasswordChanged([REDACTED])")
            }
            Message::QuickConnectFinished(Ok(r)) => f
                .debug_tuple("QuickConnectFinished")
                .field(&r.title)
                .field(&r.protocol)
                .finish(),
            _ => f.write_str("Message"),
        }
    }
}

impl FerrumApp {
    pub fn new() -> (Self, Task<Message>) {
        let registry = Arc::new(ConnectionRegistry::new());
        let vault = Arc::new(VaultSession::new(registry.clone()));
        let vault_events = Arc::new(TokioMutex::new(vault.subscribe()));
        let watchdog = spawn_lock_watchdog(vault.clone(), Duration::from_secs(15));
        let transfers = TransferQueue::new(TransferQueueConfig::default());
        let conflict_rx = Arc::new(TokioMutex::new(None));

        let local_fs: Arc<dyn FileSystem> = Arc::new(LocalFs::new());
        let start_dir = std::env::current_dir()
            .map(VfsPath::local)
            .unwrap_or_else(|_| VfsPath::local(if cfg!(windows) { r"C:\" } else { "/" }));

        let left = PaneState::new(
            PaneId::Left,
            ConnectionLabel {
                title: "Local".into(),
                protocol: Protocol::Local,
                host: None,
                port: 0,
                username: String::new(),
            },
            local_fs.clone(),
            start_dir.clone(),
        );
        let right = PaneState::new(
            PaneId::Right,
            ConnectionLabel {
                title: "Local".into(),
                protocol: Protocol::Local,
                host: None,
                port: 0,
                username: String::new(),
            },
            local_fs,
            start_dir.clone(),
        );

        let prefs = UiSettings::load();
        let app = Self {
            registry,
            vault,
            vault_events,
            conflict_rx,
            transfers,
            left,
            right,
            active_pane: PaneId::Left,
            theme_mode: prefs.theme_mode,
            system_dark: false,
            keymap: prefs.keymap,
            zebra_rows: prefs.zebra_rows,
            font_size: prefs.font_size,
            lang: prefs.lang,
            drawer_expanded: false,
            show_bookmarks: false,
            bookmarks: Vec::new(),
            transfer_jobs: Vec::new(),
            pending_conflicts: HashMap::new(),
            active_conflict: None,
            modal: ActiveModal::None,
            vault_unlocked: false,
            status_toast: None,
            update_repo: update::default_update_repo(),
            update_status: UpdateStatus::Idle,
            _watchdog: watchdog,
        };

        let init_task = Task::batch([
            app.load_dir_task(PaneId::Left, start_dir.clone()),
            app.load_dir_task(PaneId::Right, start_dir),
        ]);

        (app, init_task)
    }

    pub fn title(&self) -> String {
        let vault_state = if self.vault_unlocked {
            self.lang.t("Vault unlocked", "Vault offen")
        } else {
            self.lang.t("Vault locked", "Vault gesperrt")
        };
        format!("FerrumFS — Dual-Pane File Manager ({vault_state})")
    }

    pub fn theme(&self) -> Theme {
        self.palette().to_iced_theme()
    }

    fn palette(&self) -> FerrumPalette {
        FerrumPalette::from_dark(self.theme_mode.is_dark(self.system_dark))
    }

    fn pane(&self, id: PaneId) -> &PaneState {
        match id {
            PaneId::Left => &self.left,
            PaneId::Right => &self.right,
        }
    }

    fn pane_mut(&mut self, id: PaneId) -> &mut PaneState {
        match id {
            PaneId::Left => &mut self.left,
            PaneId::Right => &mut self.right,
        }
    }

    fn load_dir_task(&self, id: PaneId, path: VfsPath) -> Task<Message> {
        let fs = self.pane(id).fs.clone();
        let target = path.clone();
        Task::perform(
            async move {
                let roots = fs.roots().await.unwrap_or_default();
                let entries = fs.list_dir(&target).await.map_err(|e| e.to_string())?;
                Ok((entries, roots))
            },
            move |res| Message::DirLoaded(id, path.clone(), res),
        )
    }

    fn save_settings(&self) {
        UiSettings {
            lang: self.lang,
            theme_mode: self.theme_mode,
            keymap: self.keymap,
            zebra_rows: self.zebra_rows,
            font_size: self.font_size,
        }
        .save();
    }

    fn default_vault_path() -> String {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("ferrumfs.ffsvault")
            .to_string_lossy()
            .into_owned()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let keys =
            keyboard::on_key_press(|key, modifiers| Some(Message::KeyPressed(key, modifiers)));
        let tick = time::every(Duration::from_millis(250)).map(|_| Message::PollTick);
        Subscription::batch([keys, tick])
    }

    pub fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::ToggleTheme => {
                self.theme_mode = self.theme_mode.next_toggle(self.system_dark);
                self.save_settings();
                Task::none()
            }
            Message::ToggleKeymap => {
                self.keymap = self.keymap.toggle();
                self.save_settings();
                self.status_toast = Some(format!("Keymap: {}", self.keymap.label()));
                Task::none()
            }
            Message::ToggleZebraRows => {
                self.zebra_rows = !self.zebra_rows;
                self.save_settings();
                Task::none()
            }
            Message::SetFontSize(size) => {
                self.font_size = size;
                self.save_settings();
                Task::none()
            }
            Message::SetLanguage(lang) => {
                self.lang = lang;
                self.save_settings();
                self.status_toast = Some(format!("Language: {}", lang.label()));
                Task::none()
            }
            Message::DismissStatus => {
                self.status_toast = None;
                Task::none()
            }
            Message::CloseModal => {
                self.modal = ActiveModal::None;
                Task::none()
            }
            Message::KeyPressed(key, mods) => {
                // Escape closes active modal
                if matches!(key, keyboard::Key::Named(keyboard::key::Named::Escape))
                    && !matches!(self.modal, ActiveModal::None)
                {
                    self.modal = ActiveModal::None;
                    return Task::none();
                }
                // Don't hijack shortcuts while typing inside a modal
                if !matches!(self.modal, ActiveModal::None) {
                    return Task::none();
                }
                let Some(action) = keymap::resolve_shortcut(self.keymap, &key, mods) else {
                    return Task::none();
                };
                match action {
                    ShortcutAction::SwitchPane => {
                        self.active_pane = self.active_pane.other();
                        Task::none()
                    }
                    ShortcutAction::CopySelection | ShortcutAction::PasteClipboard => {
                        self.update(Message::CopySelection)
                    }
                    ShortcutAction::MoveSelection => self.update(Message::MoveSelection),
                    ShortcutAction::NewFolder => {
                        self.modal = ActiveModal::NewFolder {
                            pane: self.active_pane,
                            name: String::new(),
                        };
                        Task::none()
                    }
                    ShortcutAction::DeleteSelection => {
                        self.update(Message::Pane(PaneMessage::DeleteSelected(self.active_pane)))
                    }
                    ShortcutAction::OpenQuickConnect => self.update(Message::OpenQuickConnect),
                    ShortcutAction::LockVault => self.update(Message::LockVaultNow),
                    ShortcutAction::RefreshPane => {
                        let path = self.pane(self.active_pane).current_path.clone();
                        self.load_dir_task(self.active_pane, path)
                    }
                    ShortcutAction::NavigateUp => {
                        self.update(Message::Pane(PaneMessage::NavigateUp(self.active_pane)))
                    }
                    ShortcutAction::ToggleDrawer => {
                        self.drawer_expanded = !self.drawer_expanded;
                        Task::none()
                    }
                }
            }
            Message::Pane(pm) => self.handle_pane_message(pm),
            Message::Drawer(dm) => self.handle_drawer_message(dm),
            Message::Conflict(cm) => self.handle_conflict_message(cm),
            Message::CopySelection => self.enqueue_transfer(false),
            Message::MoveSelection => self.enqueue_transfer(true),
            Message::OpenQuickConnect => {
                self.modal = ActiveModal::QuickConnect {
                    protocol: QuickProtocol::Sftp,
                    host: String::new(),
                    port: "22".into(),
                    username: String::new(),
                    password: Zeroizing::new(String::new()),
                    bucket_or_path: String::new(),
                    error: None,
                };
                Task::none()
            }
            Message::OpenSettings => {
                self.modal = ActiveModal::Settings;
                Task::none()
            }
            Message::OpenAbout => {
                self.modal = ActiveModal::About;
                Task::none()
            }
            Message::SetThemeMode(mode) => {
                self.theme_mode = mode;
                self.save_settings();
                Task::none()
            }
            Message::NewFolderNameChanged(name) => {
                if let ActiveModal::NewFolder {
                    name: ref mut n, ..
                } = self.modal
                {
                    *n = name;
                }
                Task::none()
            }
            Message::NewFolderConfirm => {
                let ActiveModal::NewFolder { pane, name } =
                    std::mem::replace(&mut self.modal, ActiveModal::None)
                else {
                    return Task::none();
                };
                let trimmed = name.trim().to_string();
                if trimmed.is_empty() {
                    return Task::none();
                }
                let fs = self.pane(pane).fs.clone();
                let target = self.pane(pane).current_path.join(&trimmed);
                Task::perform(
                    async move {
                        fs.mkdir(&target)
                            .await
                            .map(|()| format!("Ordner „{trimmed}“ erstellt"))
                            .map_err(|e| e.to_string())
                    },
                    move |res| Message::FsOpFinished(pane, res),
                )
            }
            Message::QuickProtocolChanged(p) => {
                if let ActiveModal::QuickConnect { protocol, port, .. } = &mut self.modal {
                    *protocol = p;
                    *port = p.to_protocol().default_port().to_string();
                }
                Task::none()
            }
            Message::QuickHostChanged(v) => {
                if let ActiveModal::QuickConnect { host, .. } = &mut self.modal {
                    *host = v;
                }
                Task::none()
            }
            Message::QuickPortChanged(v) => {
                if let ActiveModal::QuickConnect { port, .. } = &mut self.modal {
                    *port = v;
                }
                Task::none()
            }
            Message::QuickUserChanged(v) => {
                if let ActiveModal::QuickConnect { username, .. } = &mut self.modal {
                    *username = v;
                }
                Task::none()
            }
            Message::QuickPassChanged(v) => {
                if let ActiveModal::QuickConnect { password, .. } = &mut self.modal {
                    *password = Zeroizing::new(v);
                }
                Task::none()
            }
            Message::QuickPathChanged(v) => {
                if let ActiveModal::QuickConnect { bucket_or_path, .. } = &mut self.modal {
                    *bucket_or_path = v;
                }
                Task::none()
            }
            Message::QuickConnectSubmit => self.handle_quick_connect(),
            Message::QuickConnectFinished(res) => match res {
                Ok(r) => {
                    self.modal = ActiveModal::None;
                    let reg = self.registry.clone();
                    let fs_for_reg = r.fs.clone();
                    let pane = self.pane_mut(r.pane);
                    pane.label = ConnectionLabel {
                        title: r.title,
                        protocol: r.protocol,
                        host: Some(r.host),
                        port: r.port,
                        username: r.username,
                    };
                    pane.fs = r.fs;
                    pane.current_path = r.initial_path.clone();
                    pane.path_input = r.initial_path.as_str().to_string();
                    pane.selected.clear();
                    self.status_toast = Some("Verbunden".into());

                    let reg_task = Task::perform(
                        async move {
                            let _ = reg.register(fs_for_reg).await;
                        },
                        |_| Message::PollTick,
                    );
                    Task::batch([reg_task, self.load_dir_task(r.pane, r.initial_path)])
                }
                Err(e) => {
                    if let ActiveModal::QuickConnect { error, .. } = &mut self.modal {
                        *error = Some(e);
                    }
                    Task::none()
                }
            },
            Message::OpenVaultModal => {
                self.modal = ActiveModal::Vault {
                    path: Self::default_vault_path(),
                    passphrase: Zeroizing::new(String::new()),
                    creating: !PathBuf::from(Self::default_vault_path()).exists(),
                    auto_lock_mins: 15,
                    error: None,
                };
                Task::none()
            }
            Message::LockVaultNow => {
                let vault = self.vault.clone();
                Task::perform(
                    async move {
                        vault.lock(LockReason::Manual).await;
                        LockReason::Manual
                    },
                    Message::VaultLockedEvent,
                )
            }
            Message::VaultLockedEvent(reason) => self.handle_vault_locked(reason),
            Message::VaultPathChanged(v) => {
                if let ActiveModal::Vault { path, .. } = &mut self.modal {
                    *path = v;
                }
                Task::none()
            }
            Message::VaultPassChanged(v) => {
                if let ActiveModal::Vault { passphrase, .. } = &mut self.modal {
                    *passphrase = Zeroizing::new(v);
                }
                Task::none()
            }
            Message::VaultToggleCreate(c) => {
                if let ActiveModal::Vault { creating, .. } = &mut self.modal {
                    *creating = c;
                }
                Task::none()
            }
            Message::VaultAutoLockChanged(mins) => {
                if let ActiveModal::Vault { auto_lock_mins, .. } = &mut self.modal {
                    *auto_lock_mins = mins;
                }
                Task::none()
            }
            Message::VaultSubmit => {
                let ActiveModal::Vault {
                    path,
                    passphrase,
                    creating,
                    auto_lock_mins,
                    ..
                } = self.modal.clone()
                else {
                    return Task::none();
                };
                let vault = self.vault.clone();
                Task::perform(
                    async move {
                        if creating {
                            vault
                                .create(&path, &passphrase, KdfParams::default())
                                .await
                                .map_err(|e| e.to_string())?;
                            vault
                                .with_data_mut(|d| {
                                    d.settings.auto_lock_minutes = Some(auto_lock_mins)
                                })
                                .await
                                .map_err(|e| e.to_string())?;
                            vault.save().await.map_err(|e| e.to_string())?;
                            Ok("Neuer Vault erstellt und entsperrt".into())
                        } else {
                            vault
                                .unlock(&path, &passphrase)
                                .await
                                .map_err(|e| e.to_string())?;
                            Ok("Vault entsperrt".into())
                        }
                    },
                    Message::VaultActionFinished,
                )
            }
            Message::VaultActionFinished(res) => match res {
                Ok(msg) => {
                    self.vault_unlocked = true;
                    self.show_bookmarks = true;
                    self.modal = ActiveModal::None;
                    self.status_toast = Some(msg);
                    self.load_bookmarks_task()
                }
                Err(e) => {
                    if let ActiveModal::Vault { error, .. } = &mut self.modal {
                        *error = Some(e);
                    }
                    Task::none()
                }
            },
            Message::StartImportFileZilla => self.open_import_dialog(true),
            Message::StartImportWinScp => self.open_import_dialog(false),
            Message::ImportActionCycle(idx) => {
                if let ActiveModal::Import { plan, .. } = &mut self.modal
                    && let Some(item) = plan.items.get_mut(idx)
                {
                    item.action = match item.action {
                        ConflictResolution::Import => ConflictResolution::Skip,
                        ConflictResolution::Skip => ConflictResolution::OverwriteExisting,
                        ConflictResolution::OverwriteExisting => ConflictResolution::KeepBoth,
                        ConflictResolution::KeepBoth => ConflictResolution::Import,
                    };
                }
                Task::none()
            }
            Message::ImportCommit => {
                let ActiveModal::Import { plan, .. } =
                    std::mem::replace(&mut self.modal, ActiveModal::None)
                else {
                    return Task::none();
                };
                let vault = self.vault.clone();
                Task::perform(
                    async move {
                        let summary = vault
                            .with_data_mut(|data| commit_import(data, plan))
                            .await
                            .map_err(|e| e.to_string())?;
                        vault.save().await.map_err(|e| e.to_string())?;
                        Ok(format!(
                            "Import: {} hinzugefügt, {} überschrieben, {} übersprungen",
                            summary.added, summary.overwritten, summary.skipped
                        ))
                    },
                    Message::ImportCommitFinished,
                )
            }
            Message::ImportCommitFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.status_toast = Some(msg);
                        return self.load_bookmarks_task();
                    }
                    Err(e) => self.status_toast = Some(format!("Import fehlgeschlagen: {e}")),
                }
                Task::none()
            }
            Message::DirLoaded(id, path, res) => {
                let pane = self.pane_mut(id);
                pane.loading = false;
                match res {
                    Ok((entries, roots)) => {
                        pane.current_path = path.clone();
                        pane.path_input = path.as_str().to_string();
                        pane.entries = entries;
                        pane.roots = roots;
                        pane.selected.clear();
                        pane.error = None;
                    }
                    Err(e) => {
                        pane.error = Some(e);
                    }
                }
                Task::none()
            }
            Message::FsOpFinished(id, res) => {
                match res {
                    Ok(msg) => self.status_toast = Some(msg),
                    Err(e) => self.status_toast = Some(format!("Fehler: {e}")),
                }
                let path = self.pane(id).current_path.clone();
                self.load_dir_task(id, path)
            }
            Message::ToggleBookmarks => {
                self.show_bookmarks = !self.show_bookmarks;
                if self.show_bookmarks && self.vault_unlocked {
                    return self.load_bookmarks_task();
                }
                Task::none()
            }
            Message::BookmarksLoaded(list) => {
                self.bookmarks = list;
                Task::none()
            }
            Message::ConnectBookmark(id) => {
                let Some(bm) = self.bookmarks.iter().find(|b| b.id == id).cloned() else {
                    return Task::none();
                };
                self.connect_bookmark(bm)
            }
            Message::ContextOpen => self.handle_context_action(ContextOp::Open),
            Message::ContextOpenWith => self.handle_context_action(ContextOp::OpenWith),
            Message::ContextReveal => self.handle_context_action(ContextOp::Reveal),
            Message::ContextCopyPath => self.handle_context_action(ContextOp::CopyPath),
            Message::UpdateRepoChanged(v) => {
                self.update_repo = v;
                Task::none()
            }
            Message::CheckForUpdates => {
                let repo = self.update_repo.clone();
                self.update_status = UpdateStatus::Checking;
                Task::perform(
                    async move {
                        update::check_for_update(&repo, env!("CARGO_PKG_VERSION"))
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::UpdateCheckFinished,
                )
            }
            Message::UpdateCheckFinished(res) => {
                match res {
                    Ok(UpdateCheck::UpToDate { .. }) => {
                        self.update_status = UpdateStatus::UpToDate;
                        self.status_toast = Some(format!(
                            "FerrumFS V.{} ist aktuell",
                            env!("CARGO_PKG_VERSION")
                        ));
                    }
                    Ok(UpdateCheck::Available(info)) => {
                        self.status_toast = Some(format!("Update verfügbar: V.{}", info.version));
                        self.update_status = UpdateStatus::Available(info);
                    }
                    Err(e) => {
                        self.update_status = UpdateStatus::Error(e);
                    }
                }
                Task::none()
            }
            Message::InstallUpdate => {
                let UpdateStatus::Available(info) = self.update_status.clone() else {
                    return Task::none();
                };
                self.update_status = UpdateStatus::Downloading;
                Task::perform(
                    async move {
                        let path = update::download_and_install(&info)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(format!(
                            "V.{} installiert ({}) — bitte FerrumFS neu starten.",
                            info.version,
                            path.display()
                        ))
                    },
                    Message::UpdateInstallFinished,
                )
            }
            Message::UpdateInstallFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.status_toast = Some(msg.clone());
                        self.update_status = UpdateStatus::Installed(msg);
                    }
                    Err(e) => {
                        self.update_status = UpdateStatus::Error(e);
                    }
                }
                Task::none()
            }
            Message::PollTick => {
                let q = self.transfers.clone();
                let vev = self.vault_events.clone();
                let crx = self.conflict_rx.clone();
                let has_active_conflict = self.active_conflict.is_some();
                Task::perform(
                    async move {
                        let jobs = q.snapshot_all().await;

                        let mut locked_event = None;
                        if let Ok(mut rx) = vev.try_lock() {
                            while let Ok(ev) = rx.try_recv() {
                                if let VaultEvent::Locked(reason) = ev {
                                    locked_event = Some(reason);
                                }
                            }
                        }

                        let mut conflict = None;
                        if !has_active_conflict && let Ok(mut slot) = crx.try_lock() {
                            if slot.is_none() {
                                *slot = q.take_conflict_receiver().await;
                            }
                            if let Some(ref mut rx) = *slot
                                && let Ok(prompt) = rx.try_recv()
                            {
                                conflict = Some(prompt);
                            }
                        }

                        (jobs, locked_event, conflict)
                    },
                    |(jobs, locked_event, conflict)| Message::PollSnapshot {
                        jobs,
                        locked_event,
                        conflict: conflict.map(|p| Arc::new(std::sync::Mutex::new(Some(p)))),
                    },
                )
            }
            Message::PollSnapshot {
                jobs,
                locked_event,
                conflict,
            } => {
                self.transfer_jobs = jobs;
                if let Some(slot) = conflict
                    && let Ok(mut guard) = slot.lock()
                    && let Some(prompt) = guard.take()
                {
                    let id = prompt.transfer_id;
                    let state = ConflictDialogState {
                        source_name: prompt.source.name.clone(),
                        source_size: prompt.source.size,
                        dest_name: prompt.destination.name.clone(),
                        dest_size: prompt.destination.size,
                        rename_input: prompt.suggested_rename.clone(),
                        apply_to_all: false,
                    };
                    self.pending_conflicts.insert(id, prompt.respond);
                    self.active_conflict = Some((id, state));
                }
                if let Some(reason) = locked_event {
                    return self.handle_vault_locked(reason);
                }
                Task::none()
            }
        }
    }

    fn handle_vault_locked(&mut self, reason: LockReason) -> Task<Message> {
        self.vault_unlocked = false;
        self.bookmarks.clear();
        self.show_bookmarks = false;

        let local_fs: Arc<dyn FileSystem> = Arc::new(LocalFs::new());
        let fallback_dir = std::env::current_dir()
            .map(VfsPath::local)
            .unwrap_or_else(|_| VfsPath::local(if cfg!(windows) { r"C:\" } else { "/" }));

        let mut reload = Vec::new();
        for id in [PaneId::Left, PaneId::Right] {
            if self.pane(id).label.protocol != Protocol::Local {
                let pane = self.pane_mut(id);
                pane.label = ConnectionLabel {
                    title: "Local".into(),
                    protocol: Protocol::Local,
                    host: None,
                    port: 0,
                    username: String::new(),
                };
                pane.session_id = None;
                pane.fs = local_fs.clone();
                pane.current_path = fallback_dir.clone();
                pane.path_input = fallback_dir.as_str().to_string();
                pane.selected.clear();
                reload.push(self.load_dir_task(id, fallback_dir.clone()));
            }
        }

        let msg = match reason {
            LockReason::Manual => "Vault gesperrt und Verbindungen getrennt",
            LockReason::Inactivity => "Auto-Lock: Vault wegen Inaktivität gesperrt",
        };
        self.status_toast = Some(msg.into());
        Task::batch(reload)
    }

    fn load_bookmarks_task(&self) -> Task<Message> {
        let vault = self.vault.clone();
        Task::perform(
            async move {
                vault
                    .with_data(|d| d.bookmarks.clone())
                    .await
                    .unwrap_or_default()
            },
            Message::BookmarksLoaded,
        )
    }

    fn connect_bookmark(&mut self, bm: Bookmark) -> Task<Message> {
        let proto = match bm.protocol {
            Protocol::Sftp | Protocol::Scp => QuickProtocol::Sftp,
            Protocol::Ftp => QuickProtocol::Ftp,
            Protocol::FtpsExplicit => QuickProtocol::FtpsExplicit,
            Protocol::FtpsImplicit => QuickProtocol::FtpsImplicit,
            Protocol::WebDav => QuickProtocol::WebDav,
            Protocol::WebDavs => QuickProtocol::WebDavs,
            Protocol::S3 => QuickProtocol::S3,
            Protocol::Local | Protocol::Smb => {
                self.status_toast = Some(format!(
                    "Protokoll {:?} noch nicht über Lesezeichen verbindbar",
                    bm.protocol
                ));
                return Task::none();
            }
        };

        match bm.auth {
            AuthMethod::Password(pw) => {
                self.modal = ActiveModal::QuickConnect {
                    protocol: proto,
                    host: bm.host,
                    port: bm.port.to_string(),
                    username: bm.username,
                    password: Zeroizing::new(pw.expose().to_string()),
                    bucket_or_path: bm.initial_path.unwrap_or_default(),
                    error: None,
                };
                self.handle_quick_connect()
            }
            AuthMethod::S3Credentials {
                access_key_id,
                secret_access_key,
                ..
            } => {
                self.modal = ActiveModal::QuickConnect {
                    protocol: QuickProtocol::S3,
                    host: bm.host,
                    port: bm.port.to_string(),
                    username: access_key_id,
                    password: Zeroizing::new(secret_access_key.expose().to_string()),
                    bucket_or_path: bm.extra.s3_bucket.unwrap_or_default(),
                    error: None,
                };
                self.handle_quick_connect()
            }
            _ => {
                self.modal = ActiveModal::QuickConnect {
                    protocol: proto,
                    host: bm.host,
                    port: bm.port.to_string(),
                    username: bm.username,
                    password: Zeroizing::new(String::new()),
                    bucket_or_path: bm.initial_path.unwrap_or_default(),
                    error: Some("Bitte Passwort eingeben".into()),
                };
                Task::none()
            }
        }
    }

    fn handle_context_action(&mut self, op: ContextOp) -> Task<Message> {
        let ActiveModal::ContextMenu {
            pane,
            index,
            path,
            is_dir,
            is_local,
            ..
        } = std::mem::replace(&mut self.modal, ActiveModal::None)
        else {
            return Task::none();
        };

        match op {
            ContextOp::CopyPath => {
                self.status_toast = Some(
                    self.lang
                        .t("Path copied to clipboard", "Pfad in Zwischenablage kopiert")
                        .into(),
                );
                return iced::clipboard::write(path);
            }
            ContextOp::Open => {
                if is_dir {
                    let target = self.pane(pane).entries.get(index).map(|e| e.path.clone());
                    if let Some(dir) = target {
                        self.pane_mut(pane).loading = true;
                        return self.load_dir_task(pane, dir);
                    }
                } else if is_local {
                    match open_with_default_app(&path) {
                        Ok(()) => {
                            self.status_toast = Some(self.lang.t("Opened", "Geöffnet").into());
                        }
                        Err(e) => self.status_toast = Some(e),
                    }
                } else {
                    self.status_toast = Some(
                        self.lang
                            .t(
                                "Copy remote file locally first to open",
                                "Remote-Datei zum Öffnen zuerst lokal kopieren",
                            )
                            .into(),
                    );
                }
            }
            ContextOp::OpenWith => {
                if is_local {
                    if let Err(e) = open_with_chooser(&path) {
                        self.status_toast = Some(e);
                    }
                } else {
                    self.status_toast = Some(
                        self.lang
                            .t(
                                "Open With is available for local files",
                                "Öffnen mit ist für lokale Dateien verfügbar",
                            )
                            .into(),
                    );
                }
            }
            ContextOp::Reveal => {
                if is_local && let Err(e) = reveal_in_file_manager(&path) {
                    self.status_toast = Some(e);
                }
            }
        }
        Task::none()
    }

    fn handle_pane_message(&mut self, pm: PaneMessage) -> Task<Message> {
        match pm {
            PaneMessage::Focus(id) => {
                self.active_pane = id;
                Task::none()
            }
            PaneMessage::Navigate(id, path) => {
                self.active_pane = id;
                self.pane_mut(id).loading = true;
                self.load_dir_task(id, path)
            }
            PaneMessage::NavigateUp(id) => {
                self.active_pane = id;
                if let Some(parent) = self.pane(id).current_path.parent() {
                    self.pane_mut(id).loading = true;
                    return self.load_dir_task(id, parent);
                }
                Task::none()
            }
            PaneMessage::Refresh(id) => {
                self.active_pane = id;
                let path = self.pane(id).current_path.clone();
                self.pane_mut(id).loading = true;
                self.load_dir_task(id, path)
            }
            PaneMessage::PathInputChanged(id, s) => {
                self.pane_mut(id).path_input = s;
                Task::none()
            }
            PaneMessage::PathInputSubmit(id) => {
                let raw = self.pane(id).path_input.clone();
                let is_local = self.pane(id).fs.scheme() == Protocol::Local;
                let target = if is_local {
                    VfsPath::local(raw)
                } else {
                    VfsPath::remote(raw)
                };
                self.pane_mut(id).loading = true;
                self.load_dir_task(id, target)
            }
            PaneMessage::EntryClicked(id, idx) => {
                self.active_pane = id;
                let now = Instant::now();
                let is_double = {
                    let pane = self.pane(id);
                    matches!(pane.last_click, Some((prev, ts)) if prev == idx && now.duration_since(ts) < Duration::from_millis(400))
                };

                if is_double {
                    let entry_dir = self
                        .pane(id)
                        .entries
                        .get(idx)
                        .filter(|e| e.is_dir())
                        .map(|e| e.path.clone());
                    self.pane_mut(id).last_click = None;
                    if let Some(dir_path) = entry_dir {
                        self.pane_mut(id).loading = true;
                        return self.load_dir_task(id, dir_path);
                    }
                    return Task::none();
                }

                let pane = self.pane_mut(id);
                pane.last_click = Some((idx, now));
                pane.selected.clear();
                pane.selected.insert(idx);
                Task::none()
            }
            PaneMessage::EntryRightClicked(id, idx) => {
                self.active_pane = id;
                let info = {
                    let pane = self.pane_mut(id);
                    pane.selected.clear();
                    pane.selected.insert(idx);
                    pane.entries.get(idx).map(|e| {
                        (
                            e.name.clone(),
                            e.path.as_str().to_string(),
                            e.is_dir(),
                            e.path.is_local(),
                        )
                    })
                };
                if let Some((name, path, is_dir, is_local)) = info {
                    self.modal = ActiveModal::ContextMenu {
                        pane: id,
                        index: idx,
                        name,
                        path,
                        is_dir,
                        is_local,
                    };
                }
                Task::none()
            }
            PaneMessage::OpenTerminal(id) => {
                let pane = self.pane(id);
                let target = if let Some(ref host) = pane.label.host
                    && matches!(pane.label.protocol, Protocol::Sftp | Protocol::Scp)
                {
                    TerminalTarget::RemoteSsh {
                        host: host.clone(),
                        port: pane.label.port,
                        username: pane.label.username.clone(),
                        remote_path: pane.current_path.as_str().to_string(),
                    }
                } else {
                    TerminalTarget::Local {
                        path: pane.current_path.as_str().to_string(),
                    }
                };
                match open_terminal(&target) {
                    Ok(msg) => self.status_toast = Some(msg),
                    Err(e) => self.status_toast = Some(e),
                }
                Task::none()
            }
            PaneMessage::PromptNewFolder(id) => {
                self.active_pane = id;
                self.modal = ActiveModal::NewFolder {
                    pane: id,
                    name: String::new(),
                };
                Task::none()
            }
            PaneMessage::DeleteSelected(id) => {
                if matches!(self.modal, ActiveModal::ContextMenu { .. }) {
                    self.modal = ActiveModal::None;
                }
                let items = self.pane(id).selected_entries();
                if items.is_empty() {
                    return Task::none();
                }
                let fs = self.pane(id).fs.clone();
                let count = items.len();
                Task::perform(
                    async move {
                        for entry in items {
                            fs.remove(&entry.path, entry.is_dir())
                                .await
                                .map_err(|e| e.to_string())?;
                        }
                        Ok(format!("{count} Eintrag/Einträge gelöscht"))
                    },
                    move |res| Message::FsOpFinished(id, res),
                )
            }
        }
    }

    fn handle_drawer_message(&mut self, dm: DrawerMessage) -> Task<Message> {
        let q = self.transfers.clone();
        match dm {
            DrawerMessage::ToggleExpanded => {
                self.drawer_expanded = !self.drawer_expanded;
                Task::none()
            }
            DrawerMessage::Pause(id) => Task::perform(
                async move {
                    let _ = q.pause(id).await;
                },
                |_| Message::PollTick,
            ),
            DrawerMessage::Resume(id) => Task::perform(
                async move {
                    let _ = q.resume(id).await;
                },
                |_| Message::PollTick,
            ),
            DrawerMessage::Retry(id) => Task::perform(
                async move {
                    let _ = q.retry(id).await;
                },
                |_| Message::PollTick,
            ),
            DrawerMessage::Cancel(id) => Task::perform(
                async move {
                    let _ = q.cancel(id).await;
                },
                |_| Message::PollTick,
            ),
            DrawerMessage::ClearFinished => {
                self.transfer_jobs.retain(|j| {
                    matches!(
                        j.status,
                        crate::core::transfer::TransferStatus::Queued
                            | crate::core::transfer::TransferStatus::Running
                            | crate::core::transfer::TransferStatus::Paused
                            | crate::core::transfer::TransferStatus::WaitingConflict
                    )
                });
                Task::none()
            }
        }
    }

    fn handle_conflict_message(&mut self, cm: ConflictDialogMessage) -> Task<Message> {
        match cm {
            ConflictDialogMessage::RenameChanged(val) => {
                if let Some((_, ref mut state)) = self.active_conflict {
                    state.rename_input = val;
                }
            }
            ConflictDialogMessage::ToggleApplyToAll(val) => {
                if let Some((_, ref mut state)) = self.active_conflict {
                    state.apply_to_all = val;
                }
            }
            ConflictDialogMessage::Choose(action) => {
                if let Some((id, state)) = self.active_conflict.take()
                    && let Some(tx) = self.pending_conflicts.remove(&id)
                {
                    let _ = tx.send(ConflictDecision {
                        action,
                        apply_to_all: state.apply_to_all,
                    });
                }
            }
        }
        Task::none()
    }

    fn enqueue_transfer(&mut self, is_move: bool) -> Task<Message> {
        if matches!(self.modal, ActiveModal::ContextMenu { .. }) {
            self.modal = ActiveModal::None;
        }
        let src_id = self.active_pane;
        let dst_id = src_id.other();
        let selected = self.pane(src_id).selected_entries();
        if selected.is_empty() {
            self.status_toast = Some("Bitte zuerst Dateien auswählen".into());
            return Task::none();
        }
        let src_fs = self.pane(src_id).fs.clone();
        let src_sid = self.pane(src_id).session_id;
        let dst_fs = self.pane(dst_id).fs.clone();
        let dst_sid = self.pane(dst_id).session_id;
        let dst_dir = self.pane(dst_id).current_path.clone();

        let q = self.transfers.clone();
        self.drawer_expanded = true;
        let batch = BatchId::new();

        Task::perform(
            async move {
                for entry in selected {
                    let src_ep = TransferEndpoint {
                        session_id: src_sid,
                        fs: src_fs.clone(),
                        path: entry.path,
                    };
                    let dst_ep = TransferEndpoint {
                        session_id: dst_sid,
                        fs: dst_fs.clone(),
                        path: dst_dir.join(&entry.name),
                    };
                    if is_move {
                        let _ = q.enqueue_move(batch, src_ep, dst_ep).await;
                    } else {
                        let _ = q.enqueue_copy(batch, src_ep, dst_ep).await;
                    }
                }
            },
            |_| Message::PollTick,
        )
    }

    fn handle_quick_connect(&mut self) -> Task<Message> {
        let ActiveModal::QuickConnect {
            protocol,
            host,
            port,
            username,
            password,
            bucket_or_path,
            ..
        } = self.modal.clone()
        else {
            return Task::none();
        };

        let target_pane = self.active_pane;
        let host = host.trim().to_string();
        if host.is_empty() {
            if let ActiveModal::QuickConnect { error, .. } = &mut self.modal {
                *error = Some("Bitte einen Host angeben".into());
            }
            return Task::none();
        }
        let port_num = port
            .parse::<u16>()
            .unwrap_or_else(|_| protocol.to_protocol().default_port());

        Task::perform(
            async move {
                let proto = protocol.to_protocol();
                let fs: Arc<dyn FileSystem> = match protocol {
                    QuickProtocol::Sftp => {
                        let sftp = SftpFs::connect(SftpConfig {
                            host: host.clone(),
                            port: port_num,
                            username: username.clone(),
                            auth: SshAuth::Password(SecretString::new(password.as_str())),
                            host_key_policy: tofu_host_key_policy(host.clone(), port_num),
                            timeout: Duration::from_secs(15),
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                        Arc::new(sftp)
                    }
                    QuickProtocol::Ftp
                    | QuickProtocol::FtpsExplicit
                    | QuickProtocol::FtpsImplicit => {
                        let tls_mode = match protocol {
                            QuickProtocol::Ftp => FtpTlsMode::Plain,
                            QuickProtocol::FtpsExplicit => FtpTlsMode::Explicit,
                            _ => FtpTlsMode::Implicit,
                        };
                        let ftp = FtpFs::connect(FtpConfig {
                            host: host.clone(),
                            port: port_num,
                            username: username.clone(),
                            password: SecretString::new(password.as_str()),
                            tls_mode,
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                        Arc::new(ftp)
                    }
                    QuickProtocol::WebDav | QuickProtocol::WebDavs => {
                        let scheme = if matches!(protocol, QuickProtocol::WebDavs) {
                            "https"
                        } else {
                            "http"
                        };
                        let base_url =
                            format!("{scheme}://{host}:{port_num}{}", bucket_or_path.trim());
                        let dav = WebDavFs::new(WebDavConfig {
                            base_url,
                            auth: WebDavAuth::Basic {
                                username: username.clone(),
                                password: SecretString::new(password.as_str()),
                            },
                        })
                        .map_err(|e| e.to_string())?;
                        Arc::new(dav)
                    }
                    QuickProtocol::S3 => {
                        let s3 = S3Fs::new(S3Config {
                            endpoint: if host.contains("://") {
                                host.clone()
                            } else {
                                format!("https://{host}")
                            },
                            region: "us-east-1".into(),
                            bucket: bucket_or_path.trim().to_string(),
                            access_key_id: username.clone(),
                            secret_access_key: SecretString::new(password.as_str()),
                            session_token: None,
                            force_path_style: true,
                        })
                        .map_err(|e| e.to_string())?;
                        Arc::new(s3)
                    }
                };
                let title = if username.is_empty() {
                    host.clone()
                } else {
                    format!("{username}@{host}")
                };
                Ok(QuickConnectResult {
                    pane: target_pane,
                    title,
                    protocol: proto,
                    host,
                    port: port_num,
                    username,
                    fs,
                    initial_path: VfsPath::remote("/"),
                })
            },
            Message::QuickConnectFinished,
        )
    }

    fn open_import_dialog(&mut self, is_filezilla: bool) -> Task<Message> {
        if !self.vault_unlocked {
            self.status_toast = Some("Bitte zuerst den Vault entsperren".into());
            return self.update(Message::OpenVaultModal);
        }
        let Some(path) = rfd::FileDialog::new()
            .add_filter(
                if is_filezilla {
                    "FileZilla XML"
                } else {
                    "WinSCP INI"
                },
                if is_filezilla { &["xml"] } else { &["ini"] },
            )
            .pick_file()
        else {
            return Task::none();
        };

        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                self.status_toast = Some(format!("Datei nicht lesbar: {e}"));
                return Task::none();
            }
        };

        let parsed = if is_filezilla {
            parse_filezilla_xml(&content)
        } else {
            parse_winscp_ini(&content)
        };
        let report = match parsed {
            Ok(r) => r,
            Err(e) => {
                self.status_toast = Some(format!("Import-Fehler: {e}"));
                return Task::none();
            }
        };

        let plan = plan_import(&self.bookmarks, report.candidates);
        self.modal = ActiveModal::Import {
            source_label: if is_filezilla {
                "FileZilla sitemanager.xml".into()
            } else {
                "WinSCP.ini".into()
            },
            warnings: report.warnings,
            plan,
            error: None,
        };
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let p = self.palette();

        // Top toolbar
        let theme_icon = if p.is_dark {
            icons::sun(14.0, p.text_secondary)
        } else {
            icons::moon(14.0, p.text_secondary)
        };
        let vault_icon = if self.vault_unlocked {
            icons::unlock(14.0, p.success)
        } else {
            icons::lock(14.0, p.text_secondary)
        };

        let toolbar = container(
            row![
                text("FerrumFS").size(15).color(p.text_primary),
                text("Dual-Pane").size(11).color(p.text_muted),
                Space::with_width(12),
                button(
                    row![
                        icons::server(13.0, p.accent),
                        text(self.lang.t("Connect", "Verbinden"))
                            .size(12)
                            .color(p.text_primary),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center)
                )
                .padding([5, 10])
                .style(theme::ghost_button(p, false))
                .on_press(Message::OpenQuickConnect),
                button(
                    text(format!(
                        "{} ({})",
                        self.lang.t("Bookmarks", "Lesezeichen"),
                        self.bookmarks.len()
                    ))
                    .size(12)
                    .color(p.text_primary),
                )
                .padding([5, 8])
                .style(theme::ghost_button(p, self.show_bookmarks))
                .on_press(Message::ToggleBookmarks),
                button(
                    row![
                        icons::import(13.0, p.text_secondary),
                        text("FileZilla").size(12).color(p.text_primary),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center)
                )
                .padding([5, 8])
                .style(theme::ghost_button(p, false))
                .on_press(Message::StartImportFileZilla),
                button(
                    row![
                        icons::import(13.0, p.text_secondary),
                        text("WinSCP").size(12).color(p.text_primary),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center)
                )
                .padding([5, 8])
                .style(theme::ghost_button(p, false))
                .on_press(Message::StartImportWinScp),
                Space::with_width(Length::Fill),
                button(text(self.keymap.label()).size(11).color(p.text_secondary))
                    .padding([5, 8])
                    .style(theme::ghost_button(p, false))
                    .on_press(Message::ToggleKeymap),
                button(theme_icon)
                    .padding([5, 8])
                    .style(theme::ghost_button(p, false))
                    .on_press(Message::ToggleTheme),
                button(icons::settings(14.0, p.text_secondary))
                    .padding([5, 8])
                    .style(theme::ghost_button(
                        p,
                        matches!(self.modal, ActiveModal::Settings),
                    ))
                    .on_press(Message::OpenSettings),
                button(icons::info(14.0, p.text_secondary))
                    .padding([5, 8])
                    .style(theme::ghost_button(
                        p,
                        matches!(self.modal, ActiveModal::About),
                    ))
                    .on_press(Message::OpenAbout),
                button(
                    row![
                        vault_icon,
                        text(if self.vault_unlocked {
                            self.lang.t("Lock", "Sperren")
                        } else {
                            "Vault"
                        })
                        .size(12)
                        .color(p.text_primary),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center)
                )
                .padding([5, 10])
                .style(theme::ghost_button(p, self.vault_unlocked))
                .on_press(if self.vault_unlocked {
                    Message::LockVaultNow
                } else {
                    Message::OpenVaultModal
                }),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
            .padding([8, 12]),
        )
        .width(Length::Fill)
        .style(move |_| theme::toolbar_bg(p));

        // Subtle action strip (Commander keys)
        let action_bar = row![
            button(text(self.lang.t("F5 Copy", "F5 Kopieren")).size(11))
                .padding([4, 10])
                .style(theme::ghost_button(p, false))
                .on_press(Message::CopySelection),
            button(text(self.lang.t("F6 Move", "F6 Verschieben")).size(11))
                .padding([4, 10])
                .style(theme::ghost_button(p, false))
                .on_press(Message::MoveSelection),
            button(text(self.lang.t("F7 New Folder", "F7 Neuer Ordner")).size(11))
                .padding([4, 10])
                .style(theme::ghost_button(p, false))
                .on_press(Message::Pane(PaneMessage::PromptNewFolder(
                    self.active_pane
                ))),
            button(
                text(self.lang.t("F8 Delete", "F8 Löschen"))
                    .size(11)
                    .color(p.danger),
            )
            .padding([4, 10])
            .style(theme::ghost_button(p, false))
            .on_press(Message::Pane(PaneMessage::DeleteSelected(self.active_pane))),
            Space::with_width(Length::Fill),
            if let Some(ref toast) = self.status_toast {
                Element::from(
                    button(text(toast).size(11).color(p.accent))
                        .padding([2, 8])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::DismissStatus),
                )
            } else {
                Space::with_width(0).into()
            },
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .padding([4, 12]);

        let divider = container(Space::with_height(Length::Fixed(1.0)))
            .width(Length::Fill)
            .style(move |_| theme::hairline(p));

        let panes_row = row![
            panes::view_pane(
                &self.left,
                self.active_pane == PaneId::Left,
                p,
                self.lang,
                self.zebra_rows,
                self.font_size,
            )
            .map(Message::Pane),
            panes::view_pane(
                &self.right,
                self.active_pane == PaneId::Right,
                p,
                self.lang,
                self.zebra_rows,
                self.font_size,
            )
            .map(Message::Pane),
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill);

        let workspace: Element<'_, Message> = if self.show_bookmarks {
            let mut list = column![text("Vault-Lesezeichen").size(12).color(p.text_secondary),]
                .spacing(4)
                .padding([8, 10]);

            if !self.vault_unlocked {
                list = list.push(
                    text("Vault entsperren, um Lesezeichen zu sehen.")
                        .size(11)
                        .color(p.text_muted),
                );
            } else if self.bookmarks.is_empty() {
                list = list.push(
                    text("Noch keine Lesezeichen. Nutze FileZilla- oder WinSCP-Import.")
                        .size(11)
                        .color(p.text_muted),
                );
            } else {
                for bm in &self.bookmarks {
                    let sub = format!("{:?} · {}", bm.protocol, bm.host);
                    list = list.push(
                        button(
                            column![
                                text(&bm.name).size(12).color(p.text_primary),
                                text(sub).size(10).font(Font::MONOSPACE).color(p.text_muted),
                            ]
                            .spacing(1),
                        )
                        .width(Length::Fill)
                        .padding([5, 6])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::ConnectBookmark(bm.id)),
                    );
                }
            }

            let sidebar = container(scrollable(list).height(Length::Fill))
                .width(Length::Fixed(220.0))
                .height(Length::Fill)
                .style(move |_| theme::pane_card(p, false));

            row![sidebar, panes_row]
                .spacing(10)
                .padding([6, 12])
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            container(panes_row)
                .padding([6, 12])
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        };

        let drawer_view =
            drawer::view_drawer(self.drawer_expanded, &self.transfer_jobs, p, self.lang)
                .map(Message::Drawer);

        let base = container(
            column![toolbar, divider, action_bar, workspace, drawer_view]
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_| theme::window_bg(p));

        // Modal overlays
        if let Some((_, ref conflict)) = self.active_conflict {
            return stack![
                base,
                drawer::view_conflict_dialog(conflict, p, self.lang).map(Message::Conflict)
            ]
            .into();
        }

        match &self.modal {
            ActiveModal::None => base.into(),
            ActiveModal::NewFolder { name, .. } => {
                let card = container(
                    column![
                        text("Neuer Ordner").size(15).color(p.text_primary),
                        text_input("Ordnername…", name)
                            .on_input(Message::NewFolderNameChanged)
                            .on_submit(Message::NewFolderConfirm)
                            .padding([6, 8])
                            .style(theme::subtle_input(p)),
                        row![
                            Space::with_width(Length::Fill),
                            button(text("Abbrechen").size(12))
                                .padding([6, 12])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                            button(text("Erstellen").size(12))
                                .padding([6, 14])
                                .style(theme::primary_button(p))
                                .on_press(Message::NewFolderConfirm),
                        ]
                        .spacing(8),
                    ]
                    .spacing(12),
                )
                .padding(20)
                .width(Length::Fixed(380.0))
                .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
            ActiveModal::QuickConnect {
                protocol,
                host,
                port,
                username,
                password,
                bucket_or_path,
                error,
            } => {
                let card = container(
                    column![
                        row![
                            text("Schnellverbindung (Cmd/Ctrl+K)")
                                .size(15)
                                .color(p.text_primary),
                            Space::with_width(Length::Fill),
                            button(icons::close(14.0, p.text_secondary))
                                .padding([2, 4])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                        ]
                        .align_y(Alignment::Center),
                        pick_list(
                            &QuickProtocol::ALL[..],
                            Some(*protocol),
                            Message::QuickProtocolChanged
                        )
                        .width(Length::Fill),
                        row![
                            text_input("Host / Endpoint", host)
                                .on_input(Message::QuickHostChanged)
                                .padding([6, 8])
                                .style(theme::subtle_input(p))
                                .width(Length::FillPortion(3)),
                            text_input("Port", port)
                                .on_input(Message::QuickPortChanged)
                                .padding([6, 8])
                                .style(theme::subtle_input(p))
                                .width(Length::FillPortion(1)),
                        ]
                        .spacing(8),
                        text_input("Benutzer / Access Key", username)
                            .on_input(Message::QuickUserChanged)
                            .padding([6, 8])
                            .style(theme::subtle_input(p)),
                        text_input("Passwort / Secret Key", password)
                            .secure(true)
                            .on_input(Message::QuickPassChanged)
                            .on_submit(Message::QuickConnectSubmit)
                            .padding([6, 8])
                            .style(theme::subtle_input(p)),
                        text_input("Bucket (S3) oder Basispfad (WebDAV)", bucket_or_path)
                            .on_input(Message::QuickPathChanged)
                            .padding([6, 8])
                            .style(theme::subtle_input(p)),
                        if let Some(err) = error {
                            Element::from(text(err).size(11).color(p.danger))
                        } else {
                            Space::with_height(0).into()
                        },
                        row![
                            Space::with_width(Length::Fill),
                            button(text("Abbrechen").size(12))
                                .padding([6, 12])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                            button(text("Verbinden").size(12))
                                .padding([6, 14])
                                .style(theme::primary_button(p))
                                .on_press(Message::QuickConnectSubmit),
                        ]
                        .spacing(8),
                    ]
                    .spacing(10),
                )
                .padding(20)
                .width(Length::Fixed(440.0))
                .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
            ActiveModal::Vault {
                path,
                passphrase,
                creating,
                auto_lock_mins,
                error,
            } => {
                let card = container(
                    column![
                        text(if *creating {
                            "Neuen Vault erstellen"
                        } else {
                            "Vault entsperren"
                        })
                        .size(16)
                        .color(p.text_primary),
                        text("Argon2id (64 MiB) + XChaCha20-Poly1305 · RAM Zeroize")
                            .size(11)
                            .color(p.text_muted),
                        text_input("Pfad zur .ffsvault Datei", path)
                            .on_input(Message::VaultPathChanged)
                            .padding([6, 8])
                            .font(Font::MONOSPACE)
                            .style(theme::subtle_input(p)),
                        text_input("Master-Passwort", passphrase)
                            .secure(true)
                            .on_input(Message::VaultPassChanged)
                            .on_submit(Message::VaultSubmit)
                            .padding([6, 8])
                            .style(theme::subtle_input(p)),
                        row![
                            text("Auto-Lock:").size(12).color(p.text_secondary),
                            button(text("5 Min").size(11))
                                .padding([3, 8])
                                .style(theme::ghost_button(p, *auto_lock_mins == 5))
                                .on_press(Message::VaultAutoLockChanged(5)),
                            button(text("15 Min").size(11))
                                .padding([3, 8])
                                .style(theme::ghost_button(p, *auto_lock_mins == 15))
                                .on_press(Message::VaultAutoLockChanged(15)),
                            button(text("30 Min").size(11))
                                .padding([3, 8])
                                .style(theme::ghost_button(p, *auto_lock_mins == 30))
                                .on_press(Message::VaultAutoLockChanged(30)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                        if let Some(err) = error {
                            Element::from(text(err).size(11).color(p.danger))
                        } else {
                            Space::with_height(0).into()
                        },
                        row![
                            button(
                                text(if *creating {
                                    "Bestehenden öffnen"
                                } else {
                                    "Neu erstellen"
                                })
                                .size(11)
                                .color(p.accent),
                            )
                            .padding([4, 8])
                            .style(theme::ghost_button(p, false))
                            .on_press(Message::VaultToggleCreate(!*creating)),
                            Space::with_width(Length::Fill),
                            button(text("Abbrechen").size(12))
                                .padding([6, 12])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                            button(
                                text(if *creating { "Erstellen" } else { "Entsperren" }).size(12),
                            )
                            .padding([6, 14])
                            .style(theme::primary_button(p))
                            .on_press(Message::VaultSubmit),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(12),
                )
                .padding(20)
                .width(Length::Fixed(460.0))
                .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
            ActiveModal::Import {
                source_label,
                warnings,
                plan,
                ..
            } => {
                let mut rows = column![].spacing(4);
                for (idx, item) in plan.items.iter().enumerate() {
                    let status_txt = match item.status {
                        ImportItemStatus::New => "Neu",
                        ImportItemStatus::DuplicateExact { .. } => "Duplikat",
                        ImportItemStatus::Conflict { .. } => "Konflikt",
                    };
                    let action_txt = match item.action {
                        ConflictResolution::Import => "Importieren",
                        ConflictResolution::Skip => "Überspringen",
                        ConflictResolution::OverwriteExisting => "Überschreiben",
                        ConflictResolution::KeepBoth => "Beide behalten",
                    };
                    rows = rows.push(
                        row![
                            text(&item.candidate.bookmark.name)
                                .size(12)
                                .color(p.text_primary)
                                .width(Length::FillPortion(2)),
                            text(format!(
                                "{:?} · {}",
                                item.candidate.bookmark.protocol, item.candidate.bookmark.host
                            ))
                            .size(11)
                            .font(Font::MONOSPACE)
                            .color(p.text_secondary)
                            .width(Length::FillPortion(3)),
                            text(status_txt)
                                .size(11)
                                .color(p.warning)
                                .width(Length::Fixed(70.0)),
                            button(text(action_txt).size(11).color(p.accent))
                                .padding([2, 8])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::ImportActionCycle(idx)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    );
                }

                let warn_note = if warnings.is_empty() {
                    Element::from(Space::with_height(0))
                } else {
                    text(format!(
                        "⚠ {} Hinweis(e) (z. B. Master-Passwort-geschützte Einträge auf Eingabe gesetzt).",
                        warnings.len()
                    ))
                    .size(11)
                    .color(p.warning)
                    .into()
                };

                let card = container(
                    column![
                        text(format!("Import-Vorschau: {source_label}"))
                            .size(16)
                            .color(p.text_primary),
                        warn_note,
                        scrollable(rows).height(Length::Fixed(220.0)),
                        row![
                            Space::with_width(Length::Fill),
                            button(text("Abbrechen").size(12))
                                .padding([6, 12])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                            button(text("In Vault speichern").size(12))
                                .padding([6, 14])
                                .style(theme::primary_button(p))
                                .on_press(Message::ImportCommit),
                        ]
                        .spacing(8),
                    ]
                    .spacing(12),
                )
                .padding(20)
                .width(Length::Fixed(640.0))
                .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
            ActiveModal::Settings => {
                let term_path = super::terminal::find_ferrumterm_binary()
                    .map(|pb| pb.display().to_string())
                    .unwrap_or_else(|| "System-Fallback (nicht gefunden)".into());
                let card = container(
                    column![
                        row![
                            icons::settings(16.0, p.accent),
                            text(self.lang.t("Settings", "Einstellungen"))
                                .size(16)
                                .color(p.text_primary),
                            Space::with_width(Length::Fill),
                            button(icons::close(14.0, p.text_secondary))
                                .padding([2, 4])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        row![
                            text(self.lang.t("Language:", "Sprache:"))
                                .size(12)
                                .color(p.text_secondary)
                                .width(Length::Fixed(130.0)),
                            button(text("English").size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(p, self.lang == Language::En))
                                .on_press(Message::SetLanguage(Language::En)),
                            button(text("Deutsch").size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(p, self.lang == Language::De))
                                .on_press(Message::SetLanguage(Language::De)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                        row![
                            text(self.lang.t("Appearance:", "Erscheinungsbild:"))
                                .size(12)
                                .color(p.text_secondary)
                                .width(Length::Fixed(130.0)),
                            button(text("Auto").size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(p, self.theme_mode == ThemeMode::Auto))
                                .on_press(Message::SetThemeMode(ThemeMode::Auto)),
                            button(text("Light").size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(p, self.theme_mode == ThemeMode::Light))
                                .on_press(Message::SetThemeMode(ThemeMode::Light)),
                            button(text("Dark").size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(p, self.theme_mode == ThemeMode::Dark))
                                .on_press(Message::SetThemeMode(ThemeMode::Dark)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                        row![
                            text("Keymap-Profil:")
                                .size(12)
                                .color(p.text_secondary)
                                .width(Length::Fixed(130.0)),
                            button(text(self.keymap.label()).size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(p, true))
                                .on_press(Message::ToggleKeymap),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                        row![
                            text(self.lang.t("Zebra stripes:", "Zebrastreifen:"))
                                .size(12)
                                .color(p.text_secondary)
                                .width(Length::Fixed(130.0)),
                            button(
                                text(if self.zebra_rows {
                                    self.lang.t("On", "An")
                                } else {
                                    self.lang.t("Off", "Aus")
                                })
                                .size(11),
                            )
                            .padding([4, 10])
                            .style(theme::ghost_button(p, self.zebra_rows))
                            .on_press(Message::ToggleZebraRows),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                        row![
                            text(self.lang.t("Font size:", "Schriftgröße:"))
                                .size(12)
                                .color(p.text_secondary)
                                .width(Length::Fixed(130.0)),
                            button(text(ListFontSize::Small.label(self.lang)).size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(
                                    p,
                                    self.font_size == ListFontSize::Small
                                ))
                                .on_press(Message::SetFontSize(ListFontSize::Small)),
                            button(text(ListFontSize::Medium.label(self.lang)).size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(
                                    p,
                                    self.font_size == ListFontSize::Medium,
                                ))
                                .on_press(Message::SetFontSize(ListFontSize::Medium)),
                            button(text(ListFontSize::Large.label(self.lang)).size(11))
                                .padding([4, 10])
                                .style(theme::ghost_button(
                                    p,
                                    self.font_size == ListFontSize::Large
                                ))
                                .on_press(Message::SetFontSize(ListFontSize::Large)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                        column![
                            text(format!(
                                "Terminal-Backend: {}",
                                super::terminal::terminal_backend_name()
                            ))
                            .size(12)
                            .color(p.text_secondary),
                            text(term_path)
                                .size(11)
                                .font(Font::MONOSPACE)
                                .color(p.text_muted),
                        ]
                        .spacing(3),
                        column![
                            text("GitHub Update-Repository (owner/repo):")
                                .size(12)
                                .color(p.text_secondary),
                            text_input("RayTrunk/FerrumFS", &self.update_repo)
                                .on_input(Message::UpdateRepoChanged)
                                .padding([5, 8])
                                .font(Font::MONOSPACE)
                                .style(theme::subtle_input(p)),
                        ]
                        .spacing(4),
                        row![
                            Space::with_width(Length::Fill),
                            button(text(self.lang.t("Done", "Fertig")).size(12))
                                .padding([6, 16])
                                .style(theme::primary_button(p))
                                .on_press(Message::CloseModal),
                        ],
                    ]
                    .spacing(14),
                )
                .padding(20)
                .width(Length::Fixed(460.0))
                .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
            ActiveModal::About => {
                let version_line = format!(
                    "FerrumFS V.{} (c) R.Trunk {}",
                    env!("CARGO_PKG_VERSION"),
                    self.lang.t("MIT License", "MIT Lizenz")
                );
                let card = container(
                    column![
                        row![
                            icons::info(16.0, p.accent),
                            text("Info").size(16).color(p.text_primary),
                            Space::with_width(Length::Fill),
                            button(icons::close(14.0, p.text_secondary))
                                .padding([2, 4])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CloseModal),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        text(version_line).size(14).color(p.text_primary),
                        text(
                            "Schneller, plattformübergreifender Dual-Pane File Manager in Pure Rust (Iced + Tokio + Argon2id/XChaCha20-Poly1305 Vault)."
                        )
                        .size(12)
                        .color(p.text_secondary),
                        text("Protokolle: Lokal · SFTP/SCP · FTP/FTPS · S3 · WebDAV/S · SMB (optional)")
                            .size(11)
                            .font(Font::MONOSPACE)
                            .color(p.text_muted),
                        text("Terminal: FerrumTerm (GPU-beschleunigtes FAROTERM-Bundle)")
                            .size(11)
                            .font(Font::MONOSPACE)
                            .color(p.text_muted),
                        match &self.update_status {
                            UpdateStatus::Idle => Element::from(
                                text("Updates werden nur auf Klick über GitHub Releases geprüft.")
                                    .size(11)
                                    .color(p.text_muted),
                            ),
                            UpdateStatus::Checking => {
                                text("Suche nach Updates…").size(11).color(p.accent).into()
                            }
                            UpdateStatus::UpToDate => {
                                text(format!("Aktuell (V.{})", env!("CARGO_PKG_VERSION")))
                                    .size(11)
                                    .color(p.success)
                                    .into()
                            }
                            UpdateStatus::Available(info) => {
                                text(format!("Neue Version verfügbar: V.{}", info.version))
                                    .size(12)
                                    .color(p.accent)
                                    .into()
                            }
                            UpdateStatus::Downloading => {
                                text("Lade Update herunter & prüfe SHA-256…")
                                    .size(11)
                                    .color(p.accent)
                                    .into()
                            }
                            UpdateStatus::Installed(msg) => {
                                text(msg).size(11).color(p.success).into()
                            }
                            UpdateStatus::Error(err) => {
                                text(format!("Update-Fehler: {err}"))
                                    .size(11)
                                    .color(p.danger)
                                    .into()
                            }
                        },
                        row![
                            button(text(self.lang.t("Check for Updates", "Nach Updates suchen")).size(12))
                                .padding([6, 12])
                                .style(theme::ghost_button(p, false))
                                .on_press(Message::CheckForUpdates),
                            if matches!(self.update_status, UpdateStatus::Available(_)) {
                                Element::from(
                                    button(text(self.lang.t("Install", "Installieren")).size(12))
                                        .padding([6, 12])
                                        .style(theme::primary_button(p))
                                        .on_press(Message::InstallUpdate),
                                )
                            } else {
                                Space::with_width(0).into()
                            },
                            Space::with_width(Length::Fill),
                            button(text(self.lang.t("Close", "Schließen")).size(12))
                                .padding([6, 16])
                                .style(theme::primary_button(p))
                                .on_press(Message::CloseModal),
                        ]
                        .spacing(8),
                    ]
                    .spacing(12),
                )
                .padding(20)
                .width(Length::Fixed(460.0))
                .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
            ActiveModal::ContextMenu {
                pane,
                name,
                is_dir,
                is_local,
                ..
            } => {
                let mut menu = column![
                    text(name).size(13).color(p.text_primary),
                    container(Space::with_height(Length::Fixed(1.0)))
                        .width(Length::Fill)
                        .style(move |_| theme::hairline(p)),
                ]
                .spacing(4);

                if *is_dir || *is_local {
                    menu = menu.push(
                        button(text(self.lang.t("Open", "Öffnen")).size(12))
                            .width(Length::Fill)
                            .padding([6, 10])
                            .style(theme::ghost_button(p, false))
                            .on_press(Message::ContextOpen),
                    );
                }
                if *is_local && !*is_dir {
                    menu = menu.push(
                        button(text(self.lang.t("Open with…", "Öffnen mit…")).size(12))
                            .width(Length::Fill)
                            .padding([6, 10])
                            .style(theme::ghost_button(p, false))
                            .on_press(Message::ContextOpenWith),
                    );
                }
                if *is_local {
                    menu = menu.push(
                        button(
                            text(self.lang.t("Reveal in Explorer", "Im Explorer anzeigen"))
                                .size(12),
                        )
                        .width(Length::Fill)
                        .padding([6, 10])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::ContextReveal),
                    );
                }
                menu = menu
                    .push(
                        button(text(self.lang.t("Copy path", "Pfad kopieren")).size(12))
                            .width(Length::Fill)
                            .padding([6, 10])
                            .style(theme::ghost_button(p, false))
                            .on_press(Message::ContextCopyPath),
                    )
                    .push(
                        container(Space::with_height(Length::Fixed(1.0)))
                            .width(Length::Fill)
                            .style(move |_| theme::hairline(p)),
                    )
                    .push(
                        button(
                            text(
                                self.lang
                                    .t("Copy to other pane (F5)", "In anderen Pane kopieren (F5)"),
                            )
                            .size(12),
                        )
                        .width(Length::Fill)
                        .padding([6, 10])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::CopySelection),
                    )
                    .push(
                        button(
                            text(self.lang.t(
                                "Move to other pane (F6)",
                                "In anderen Pane verschieben (F6)",
                            ))
                            .size(12),
                        )
                        .width(Length::Fill)
                        .padding([6, 10])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::MoveSelection),
                    )
                    .push(
                        button(
                            text(self.lang.t("Delete (F8)", "Löschen (F8)"))
                                .size(12)
                                .color(p.danger),
                        )
                        .width(Length::Fill)
                        .padding([6, 10])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::Pane(PaneMessage::DeleteSelected(*pane))),
                    )
                    .push(
                        button(
                            text(self.lang.t("Cancel", "Abbrechen"))
                                .size(11)
                                .color(p.text_muted),
                        )
                        .width(Length::Fill)
                        .padding([5, 10])
                        .style(theme::ghost_button(p, false))
                        .on_press(Message::CloseModal),
                    );

                let card = container(menu)
                    .padding(12)
                    .width(Length::Fixed(270.0))
                    .style(move |_| theme::modal_card(p));
                stack![base, backdrop(card)].into()
            }
        }
    }
}

enum ContextOp {
    Open,
    OpenWith,
    Reveal,
    CopyPath,
}

#[cfg(windows)]
fn open_with_default_app(path: &str) -> Result<(), String> {
    std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", path])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open file: {e}"))
}

#[cfg(target_os = "macos")]
fn open_with_default_app(path: &str) -> Result<(), String> {
    std::process::Command::new("open")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open file: {e}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_with_default_app(path: &str) -> Result<(), String> {
    std::process::Command::new("xdg-open")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open file: {e}"))
}

#[cfg(windows)]
fn open_with_chooser(path: &str) -> Result<(), String> {
    std::process::Command::new("rundll32.exe")
        .args(["shell32.dll,OpenAs_RunDLL", path])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to open app chooser: {e}"))
}

#[cfg(not(windows))]
fn open_with_chooser(path: &str) -> Result<(), String> {
    open_with_default_app(path)
}

#[cfg(windows)]
fn reveal_in_file_manager(path: &str) -> Result<(), String> {
    std::process::Command::new("explorer.exe")
        .arg(format!("/select,{path}"))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to reveal file: {e}"))
}

#[cfg(target_os = "macos")]
fn reveal_in_file_manager(path: &str) -> Result<(), String> {
    std::process::Command::new("open")
        .args(["-R", path])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to reveal file: {e}"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn reveal_in_file_manager(path: &str) -> Result<(), String> {
    let parent = std::path::Path::new(path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    open_with_default_app(&parent)
}

fn backdrop<'a>(card: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(|_| container::Style {
            background: Some(iced::Background::Color(iced::Color::from_rgba(
                0.0, 0.0, 0.0, 0.35,
            ))),
            ..Default::default()
        })
        .into()
}
