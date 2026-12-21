use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use async_trait::async_trait;
use chrono::Local;
use libunftp::ServerBuilder;
use libunftp::auth::{AuthenticationError, Authenticator, Credentials, UserDetail};
use libunftp::notification::{EventMeta, PresenceEvent, PresenceListener};
use libunftp::options::{PassiveHost, Shutdown};
use libunftp::storage::{
    Error as StorageError, ErrorKind, Fileinfo, Result as StorageResult, StorageBackend,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use unftp_sbe_fs::{Filesystem as FsBackend, Meta as FsMeta};
use zeroize::Zeroizing;

const DEFAULT_CONFIG_FILE: &str = "ferrumfs-server.toml";

/// Passive-mode TCP port range.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PassivePorts {
    pub min: u16,
    pub max: u16,
}

impl Default for PassivePorts {
    fn default() -> Self {
        Self {
            min: 50000,
            max: 50100,
        }
    }
}

/// Optional FTPS TLS configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    #[serde(default)]
    pub required: bool,
}

/// Single user definition loaded from `ferrumfs-server.toml`.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct UserEntry {
    pub username: String,
    #[serde(default)]
    pub password_hash: String,
    pub root_dir: PathBuf,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default)]
    pub anonymous: bool,
}

impl fmt::Debug for UserEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserEntry")
            .field("username", &self.username)
            .field("password_hash", &"[REDACTED]")
            .field("root_dir", &self.root_dir)
            .field("readonly", &self.readonly)
            .field("anonymous", &self.anonymous)
            .finish()
    }
}

/// Full configuration loaded from `ferrumfs-server.toml`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_greeting")]
    pub greeting: String,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub max_clients: Option<usize>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub passive_ports: PassivePorts,
    pub passive_host: Option<String>,
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

fn default_bind_addr() -> String {
    "127.0.0.1:2121".into()
}

fn default_greeting() -> String {
    "FerrumFS FTP Server ready".into()
}

fn default_idle_timeout_secs() -> u64 {
    600
}

impl ServerConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        toml::from_str(input).map_err(|e| format!("Invalid TOML configuration: {e}"))
    }

    pub fn validate(&self, check_paths: bool) -> Result<(), String> {
        if self.bind_addr.trim().is_empty() {
            return Err("bind_addr must not be empty".into());
        }
        if self.bind_addr.parse::<SocketAddr>().is_err() {
            return Err(format!(
                "Invalid bind_addr '{}' (expected IP:PORT, e.g. 127.0.0.1:2121)",
                self.bind_addr
            ));
        }
        if self.idle_timeout_secs == 0 {
            return Err("idle_timeout_secs must be greater than 0".into());
        }
        if matches!(self.max_clients, Some(0)) {
            return Err("max_clients must be greater than 0 when specified".into());
        }
        for rule in &self.allowed_ips {
            parse_ip_rule(rule)?;
        }
        if self.passive_ports.min == 0 || self.passive_ports.max <= self.passive_ports.min {
            return Err(format!(
                "Invalid passive_ports range: {}..{}",
                self.passive_ports.min, self.passive_ports.max
            ));
        }
        if let Some(ref host) = self.passive_host
            && host.trim().is_empty()
        {
            return Err("passive_host must not be empty".into());
        }
        if let Some(ref tls) = self.tls
            && check_paths
        {
            if !tls.cert_path.is_file() {
                return Err(format!(
                    "TLS certificate not found: {}",
                    tls.cert_path.display()
                ));
            }
            if !tls.key_path.is_file() {
                return Err(format!(
                    "TLS private key not found: {}",
                    tls.key_path.display()
                ));
            }
        }
        if self.users.is_empty() {
            return Err("At least one [[users]] entry is required".into());
        }
        let mut seen_users = HashSet::new();
        for u in &self.users {
            if u.username.trim().is_empty() {
                return Err("username must not be empty".into());
            }
            if !seen_users.insert(u.username.as_str()) {
                return Err(format!("Duplicate username '{}' in [[users]]", u.username));
            }
            if !u.anonymous && PasswordHash::new(&u.password_hash).is_err() {
                return Err(format!(
                    "User '{}' does not have a valid Argon2id password_hash (generate one with --hash-password)",
                    u.username
                ));
            }
            if check_paths && !u.root_dir.exists() {
                std::fs::create_dir_all(&u.root_dir).map_err(|e| {
                    format!("Failed to create root_dir '{}': {e}", u.root_dir.display())
                })?;
            }
        }
        Ok(())
    }
}

/// Authenticated FTP user carrying its jailed root directory and read-only policy.
#[derive(Debug, Clone)]
struct FerrumUser {
    username: String,
    readonly: bool,
}

impl UserDetail for FerrumUser {
    fn account_enabled(&self) -> bool {
        true
    }
}

impl fmt::Display for FerrumUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.username)
    }
}

const MAX_FAILED_ATTEMPTS: u32 = 5;
const FAIL_WINDOW: Duration = Duration::from_secs(60);
const LOCKOUT_DURATION: Duration = Duration::from_secs(300);

fn audit_log(event: &str, detail: impl fmt::Display) {
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
    eprintln!("[{ts}] [{event}] {detail}");
}

#[derive(Debug, Clone)]
struct FailRecord {
    count: u32,
    window_start: Instant,
    blocked_until: Option<Instant>,
}

/// In-memory per-IP login rate limiter to slow down brute-force and Argon2id CPU DoS.
#[derive(Debug)]
struct LoginRateLimiter {
    entries: Mutex<HashMap<IpAddr, FailRecord>>,
}

impl LoginRateLimiter {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn is_blocked(&self, ip: IpAddr, now: Instant) -> bool {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.get_mut(&ip)
            && let Some(until) = rec.blocked_until
        {
            if now < until {
                return true;
            }
            rec.blocked_until = None;
            rec.count = 0;
            rec.window_start = now;
        }
        false
    }

    fn record_failure(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 1024 {
            guard.retain(|_, r| {
                r.blocked_until.is_some_and(|u| now < u)
                    || now.duration_since(r.window_start) < FAIL_WINDOW
            });
        }
        let rec = guard.entry(ip).or_insert(FailRecord {
            count: 0,
            window_start: now,
            blocked_until: None,
        });
        if now.duration_since(rec.window_start) >= FAIL_WINDOW {
            rec.count = 0;
            rec.window_start = now;
        }
        rec.count += 1;
        if rec.count >= MAX_FAILED_ATTEMPTS {
            rec.blocked_until = Some(now + LOCKOUT_DURATION);
            Some(LOCKOUT_DURATION)
        } else {
            None
        }
    }

    fn record_success(&self, ip: IpAddr) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&ip);
    }
}

/// Exact IP or CIDR prefix rule for `allowed_ips`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpRule {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpRule {
    fn matches(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpRule::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (IpRule::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

fn parse_ip_rule(raw: &str) -> Result<IpRule, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("allowed_ips entry must not be empty".into());
    }
    let (ip_part, prefix_part) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("Invalid IP/CIDR entry in allowed_ips: '{s}'"))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix: u8 = match prefix_part {
                Some(p) => p
                    .parse()
                    .map_err(|_| format!("Invalid IPv4 prefix length in '{s}'"))?,
                None => 32,
            };
            if prefix > 32 {
                return Err(format!("IPv4 prefix length out of range in '{s}'"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(IpRule::V4 {
                net: u32::from(v4) & mask,
                mask,
            })
        }
        IpAddr::V6(v6) => {
            let prefix: u8 = match prefix_part {
                Some(p) => p
                    .parse()
                    .map_err(|_| format!("Invalid IPv6 prefix length in '{s}'"))?,
                None => 128,
            };
            if prefix > 128 {
                return Err(format!("IPv6 prefix length out of range in '{s}'"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ok(IpRule::V6 {
                net: u128::from(v6) & mask,
                mask,
            })
        }
    }
}

/// Tracks active logged-in client sessions via `PresenceListener`.
#[derive(Debug, Clone)]
struct ClientCounter {
    active: Arc<AtomicUsize>,
}

impl ClientCounter {
    fn new() -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn current(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl PresenceListener for ClientCounter {
    async fn receive_presence_event(&self, event: PresenceEvent, meta: EventMeta) {
        match event {
            PresenceEvent::LoggedIn => {
                let n = self.active.fetch_add(1, Ordering::Relaxed) + 1;
                audit_log("SESSION_OPEN", format!("user={} active={n}", meta.username));
            }
            PresenceEvent::LoggedOut => {
                let _ = self
                    .active
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                        Some(v.saturating_sub(1))
                    });
                audit_log(
                    "SESSION_CLOSE",
                    format!("user={} active={}", meta.username, self.current()),
                );
            }
        }
    }
}

/// Argon2id-backed authenticator configured from `ferrumfs-server.toml`.
/// Uses a dummy hash on unknown usernames to prevent timing-based user enumeration,
/// runs Argon2id off the Tokio worker pool, and enforces IP allowlist, max clients,
/// and per-IP brute-force lockouts.
#[derive(Debug)]
struct ConfigAuthenticator {
    users: HashMap<String, UserEntry>,
    dummy_hash: String,
    limiter: LoginRateLimiter,
    allowed_ips: Vec<IpRule>,
    max_clients: Option<usize>,
    clients: ClientCounter,
}

impl ConfigAuthenticator {
    fn new(
        users: Vec<UserEntry>,
        allowed_ips: Vec<IpRule>,
        max_clients: Option<usize>,
        clients: ClientCounter,
    ) -> Self {
        let map = users.into_iter().map(|u| (u.username.clone(), u)).collect();
        let dummy_hash = hash_password("ferrumfs-dummy-timing-guard")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        Self {
            users: map,
            dummy_hash,
            limiter: LoginRateLimiter::new(),
            allowed_ips,
            max_clients,
            clients,
        }
    }

    fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        self.allowed_ips.is_empty() || self.allowed_ips.iter().any(|r| r.matches(ip))
    }
}

#[async_trait]
impl Authenticator<FerrumUser> for ConfigAuthenticator {
    async fn authenticate(
        &self,
        username: &str,
        creds: &Credentials,
    ) -> Result<FerrumUser, AuthenticationError> {
        let ip = creds.source_ip;
        if !self.is_ip_allowed(ip) {
            audit_log("AUTH_DENY_IP", format!("user={username} ip={ip}"));
            return Err(AuthenticationError::BadPassword);
        }
        if let Some(max) = self.max_clients
            && self.clients.current() >= max
        {
            audit_log(
                "AUTH_LIMIT",
                format!("user={username} ip={ip} max_clients={max}"),
            );
            return Err(AuthenticationError::BadPassword);
        }
        let now = Instant::now();
        if self.limiter.is_blocked(ip, now) {
            audit_log("AUTH_BLOCKED", format!("user={username} ip={ip}"));
            return Err(AuthenticationError::BadPassword);
        }

        let Some(entry) = self.users.get(username) else {
            let candidate = creds.password.clone().unwrap_or_default();
            let dummy = self.dummy_hash.clone();
            let _ =
                tokio::task::spawn_blocking(move || verify_password_hash(&candidate, &dummy)).await;
            let locked = self.limiter.record_failure(ip, Instant::now());
            audit_log(
                "AUTH_FAIL",
                format!(
                    "user={username} ip={ip} reason=unknown{}",
                    if locked.is_some() { " (locked)" } else { "" }
                ),
            );
            return Err(AuthenticationError::BadPassword);
        };

        if entry.anonymous {
            self.limiter.record_success(ip);
            audit_log(
                "AUTH_OK",
                format!("user={} ip={ip} (anonymous)", entry.username),
            );
            return Ok(FerrumUser {
                username: entry.username.clone(),
                readonly: entry.readonly,
            });
        }

        let Some(password) = creds.password.clone() else {
            let _ = self.limiter.record_failure(ip, Instant::now());
            audit_log("AUTH_FAIL", format!("user={username} ip={ip} reason=empty"));
            return Err(AuthenticationError::BadPassword);
        };

        let stored = entry.password_hash.clone();
        let verified =
            tokio::task::spawn_blocking(move || verify_password_hash(&password, &stored))
                .await
                .map_err(|_| AuthenticationError::BadPassword)?;

        if verified.is_err() {
            let locked = self.limiter.record_failure(ip, Instant::now());
            audit_log(
                "AUTH_FAIL",
                format!(
                    "user={username} ip={ip} reason=bad_password{}",
                    if locked.is_some() { " (locked)" } else { "" }
                ),
            );
            return Err(AuthenticationError::BadPassword);
        }

        self.limiter.record_success(ip);
        audit_log("AUTH_OK", format!("user={} ip={ip}", entry.username));
        Ok(FerrumUser {
            username: entry.username.clone(),
            readonly: entry.readonly,
        })
    }
}

/// Storage backend giving each user a strictly jailed `unftp_sbe_fs::Filesystem` root
/// and enforcing `readonly = true` on mutating commands.
#[derive(Debug, Clone)]
struct PerUserFs {
    backends: Arc<HashMap<String, Arc<FsBackend>>>,
}

impl PerUserFs {
    fn from_users(users: &[UserEntry]) -> Result<Self, String> {
        let mut map = HashMap::new();
        for u in users {
            std::fs::create_dir_all(&u.root_dir).map_err(|e| {
                format!(
                    "root_dir '{}' konnte nicht erstellt werden: {e}",
                    u.root_dir.display()
                )
            })?;
            let backend = FsBackend::new(&u.root_dir);
            map.insert(u.username.clone(), Arc::new(backend));
        }
        Ok(Self {
            backends: Arc::new(map),
        })
    }

    fn backend_for(&self, user: &FerrumUser) -> StorageResult<Arc<FsBackend>> {
        self.backends
            .get(&user.username)
            .cloned()
            .ok_or_else(|| StorageError::from(ErrorKind::PermanentDirectoryNotAvailable))
    }

    fn ensure_writable(user: &FerrumUser) -> StorageResult<()> {
        if user.readonly {
            Err(StorageError::new(
                ErrorKind::PermissionDenied,
                "Benutzer hat nur Lesezugriff (readonly = true)",
            ))
        } else {
            Ok(())
        }
    }
}

/// Minimal `UserDetail` wrapper delegating storage calls to `unftp_sbe_fs::Filesystem`.
#[async_trait]
impl StorageBackend<FerrumUser> for PerUserFs {
    type Metadata = FsMeta;

    fn supported_features(&self) -> u32 {
        self.backends
            .values()
            .next()
            .map(|b| StorageBackend::<libunftp::auth::DefaultUser>::supported_features(b.as_ref()))
            .unwrap_or(0)
    }

    async fn metadata<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<Self::Metadata> {
        let fs = self.backend_for(user)?;
        StorageBackend::metadata(fs.as_ref(), &libunftp::auth::DefaultUser, path).await
    }

    async fn list<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<Vec<Fileinfo<PathBuf, Self::Metadata>>>
    where
        Self::Metadata: libunftp::storage::Metadata,
    {
        let fs = self.backend_for(user)?;
        StorageBackend::list(fs.as_ref(), &libunftp::auth::DefaultUser, path).await
    }

    async fn get<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
        start_pos: u64,
    ) -> StorageResult<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        let fs = self.backend_for(user)?;
        StorageBackend::get(fs.as_ref(), &libunftp::auth::DefaultUser, path, start_pos).await
    }

    async fn put<
        P: AsRef<Path> + Send + fmt::Debug,
        R: AsyncRead + Send + Sync + Unpin + 'static,
    >(
        &self,
        user: &FerrumUser,
        input: R,
        path: P,
        start_pos: u64,
    ) -> StorageResult<u64> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        let label = format!("{:?}", path.as_ref());
        let bytes = StorageBackend::put(
            fs.as_ref(),
            &libunftp::auth::DefaultUser,
            input,
            path,
            start_pos,
        )
        .await?;
        audit_log(
            "PUT",
            format!("user={} path={label} bytes={bytes}", user.username),
        );
        Ok(bytes)
    }

    async fn del<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        let label = format!("{:?}", path.as_ref());
        StorageBackend::del(fs.as_ref(), &libunftp::auth::DefaultUser, path).await?;
        audit_log("DEL", format!("user={} path={label}", user.username));
        Ok(())
    }

    async fn mkd<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        let label = format!("{:?}", path.as_ref());
        StorageBackend::mkd(fs.as_ref(), &libunftp::auth::DefaultUser, path).await?;
        audit_log("MKD", format!("user={} path={label}", user.username));
        Ok(())
    }

    async fn rename<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        from: P,
        to: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        let from_lbl = format!("{:?}", from.as_ref());
        let to_lbl = format!("{:?}", to.as_ref());
        StorageBackend::rename(fs.as_ref(), &libunftp::auth::DefaultUser, from, to).await?;
        audit_log(
            "RENAME",
            format!("user={} from={from_lbl} to={to_lbl}", user.username),
        );
        Ok(())
    }

    async fn rmd<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        let label = format!("{:?}", path.as_ref());
        StorageBackend::rmd(fs.as_ref(), &libunftp::auth::DefaultUser, path).await?;
        audit_log("RMD", format!("user={} path={label}", user.username));
        Ok(())
    }

    async fn cwd<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        let fs = self.backend_for(user)?;
        StorageBackend::cwd(fs.as_ref(), &libunftp::auth::DefaultUser, path).await
    }
}

/// Generate an Argon2id PHC hash string for `ferrumfs-server.toml`.
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Argon2id Hashing fehlgeschlagen: {e}"))
}

/// Verify a plaintext password against a stored Argon2id PHC hash string.
pub fn verify_password_hash(password: &str, phc_hash: &str) -> Result<(), String> {
    let parsed =
        PasswordHash::new(phc_hash).map_err(|e| format!("Ungültiges Password-Hash-Format: {e}"))?;
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| "Passwort stimmt nicht überein".into())
}

fn default_config_template() -> &'static str {
    include_str!("../../ferrumfs-server.example.toml")
}

fn read_password_hidden() -> Result<Zeroizing<String>, String> {
    #[cfg(windows)]
    {
        const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
            fn GetConsoleMode(h_console_handle: *mut core::ffi::c_void, lp_mode: *mut u32) -> i32;
            fn SetConsoleMode(h_console_handle: *mut core::ffi::c_void, dw_mode: u32) -> i32;
        }
        struct EchoGuard {
            handle: *mut core::ffi::c_void,
            orig_mode: u32,
        }
        impl Drop for EchoGuard {
            fn drop(&mut self) {
                unsafe {
                    SetConsoleMode(self.handle, self.orig_mode);
                }
            }
        }
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode: u32 = 0;
        let _guard = if unsafe { GetConsoleMode(handle, &mut mode) } != 0 {
            unsafe {
                SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT);
            }
            Some(EchoGuard {
                handle,
                orig_mode: mode,
            })
        } else {
            None
        };
        let mut buf = Zeroizing::new(String::new());
        io::stdin()
            .lock()
            .read_line(&mut buf)
            .map_err(|e| format!("Failed to read password: {e}"))?;
        if _guard.is_some() {
            eprintln!();
        }
        Ok(buf)
    }
    #[cfg(unix)]
    {
        let echo_off = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let mut buf = Zeroizing::new(String::new());
        let res = io::stdin()
            .lock()
            .read_line(&mut buf)
            .map_err(|e| format!("Failed to read password: {e}"));
        if echo_off {
            let _ = std::process::Command::new("stty").arg("echo").status();
            eprintln!();
        }
        res.map(|_| buf)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let mut buf = Zeroizing::new(String::new());
        io::stdin()
            .lock()
            .read_line(&mut buf)
            .map_err(|e| format!("Failed to read password: {e}"))?;
        Ok(buf)
    }
}

async fn shutdown_signal() -> Shutdown {
    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => audit_log("SHUTDOWN", "received Ctrl+C"),
            _ = term.recv() => audit_log("SHUTDOWN", "received SIGTERM"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        audit_log("SHUTDOWN", "received Ctrl+C");
    }
    Shutdown::new().grace_period(Duration::from_secs(10))
}

fn print_help() {
    println!(
        "FerrumFS FTP/FTPS Server V.{} (c) R.Trunk (MIT)\n\n\
         Usage:\n  \
           ferrumfs-server [--config <path>]       Start server (default: ferrumfs-server.toml)\n  \
           ferrumfs-server --init-config [path]    Write an example configuration file\n  \
           ferrumfs-server --check-config          Validate configuration without starting\n  \
           ferrumfs-server --hash-password         Generate an Argon2id password hash\n  \
           ferrumfs-server --help                  Show this help message\n  \
           ferrumfs-server --version               Show version information",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() {
    if let Err(err) = run_cli().await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

async fn run_cli() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_FILE);
    let mut check_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            "--version" | "-V" => {
                println!(
                    "ferrumfs-server V.{} (c) R.Trunk MIT",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            "--hash-password" => {
                eprint!("Enter password: ");
                let _ = io::stderr().flush();
                let buf = read_password_hidden()?;
                let pw = buf.trim_end_matches(&['\r', '\n'][..]);
                if pw.is_empty() {
                    return Err("Password must not be empty".into());
                }
                let hash = hash_password(pw)?;
                println!("{hash}");
                return Ok(());
            }
            "--init-config" => {
                let dest = args
                    .get(i + 1)
                    .filter(|s| !s.starts_with('-'))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_FILE));
                if dest.exists() {
                    return Err(format!(
                        "File '{}' already exists — refusing to overwrite",
                        dest.display()
                    ));
                }
                std::fs::write(&dest, default_config_template())
                    .map_err(|e| format!("Failed to write '{}': {e}", dest.display()))?;
                println!("Wrote example config: {}", dest.display());
                return Ok(());
            }
            "--config" | "-c" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --config".to_string())?;
                config_path = PathBuf::from(val);
                i += 1;
            }
            "--check-config" => {
                check_only = true;
            }
            other => {
                return Err(format!("Unknown option: {other} (use --help for usage)"));
            }
        }
        i += 1;
    }

    let mut content = String::new();
    std::fs::File::open(&config_path)
        .map_err(|e| {
            format!(
                "Cannot read config '{}': {e} (use --init-config to generate one)",
                config_path.display()
            )
        })?
        .read_to_string(&mut content)
        .map_err(|e| format!("Failed to read '{}': {e}", config_path.display()))?;

    let cfg = ServerConfig::from_toml_str(&content)?;
    cfg.validate(true)?;

    if check_only {
        println!(
            "OK: {} is valid ({} users, bind: {}, passive: {}..={}, idle_timeout: {}s)",
            config_path.display(),
            cfg.users.len(),
            cfg.bind_addr,
            cfg.passive_ports.min,
            cfg.passive_ports.max,
            cfg.idle_timeout_secs
        );
        return Ok(());
    }

    let allowed_ips: Vec<IpRule> = cfg
        .allowed_ips
        .iter()
        .map(|s| parse_ip_rule(s))
        .collect::<Result<_, _>>()?;
    let clients = ClientCounter::new();

    let storage = PerUserFs::from_users(&cfg.users)?;
    let storage_clone = storage.clone();
    let auth = Arc::new(ConfigAuthenticator::new(
        cfg.users.clone(),
        allowed_ips,
        cfg.max_clients,
        clients.clone(),
    ));

    let greeting: &'static str = Box::leak(cfg.greeting.clone().into_boxed_str());
    let passive_end = cfg.passive_ports.max.saturating_add(1);
    let mut builder =
        ServerBuilder::with_authenticator(Box::new(move || storage_clone.clone()), auth)
            .greeting(greeting)
            .idle_session_timeout(cfg.idle_timeout_secs)
            .notify_presence(clients)
            .shutdown_indicator(shutdown_signal())
            .passive_ports(cfg.passive_ports.min..passive_end);

    if let Some(ref host) = cfg.passive_host {
        let passive = if let Ok(ip) = host.parse::<Ipv4Addr>() {
            PassiveHost::Ip(ip)
        } else {
            PassiveHost::Dns(host.clone())
        };
        builder = builder.passive_host(passive);
    }

    if let Some(ref tls) = cfg.tls {
        builder = builder
            .ftps(&tls.cert_path, &tls.key_path)
            .ftps_required(tls.required, tls.required);
    }

    let server = builder
        .build()
        .map_err(|e| format!("Server initialization failed: {e}"))?;

    println!(
        "FerrumFS FTP{} Server V.{} listening on {} ({} users, idle timeout {}s)",
        if cfg.tls.is_some() { "S" } else { "" },
        env!("CARGO_PKG_VERSION"),
        cfg.bind_addr,
        cfg.users.len(),
        cfg.idle_timeout_secs
    );

    server
        .listen(cfg.bind_addr)
        .await
        .map_err(|e| format!("Server error: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authenticator_returns_bad_password_for_unknown_user() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let auth = ConfigAuthenticator::new(vec![], vec![], None, ClientCounter::new());
        let res = rt.block_on(auth.authenticate(
            "nonexistent",
            &Credentials {
                password: Some("guess".into()),
                certificate_chain: None,
                source_ip: std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
        ));
        assert!(matches!(res, Err(AuthenticationError::BadPassword)));
    }

    #[test]
    fn test_ip_allowlist_and_max_clients() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let rules = vec![
            parse_ip_rule("192.168.1.0/24").unwrap(),
            parse_ip_rule("::1").unwrap(),
        ];
        assert!(rules[0].matches(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))));
        assert!(!rules[0].matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(rules[1].matches(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
        assert!(parse_ip_rule("192.168.1.0/99").is_err());

        let clients = ClientCounter::new();
        clients.active.store(1, Ordering::Relaxed);
        let anon = UserEntry {
            username: "anon".into(),
            password_hash: String::new(),
            root_dir: PathBuf::from("."),
            readonly: true,
            anonymous: true,
        };
        let auth = ConfigAuthenticator::new(vec![anon], rules, Some(1), clients);
        // Denied by IP allowlist
        let denied_ip = rt.block_on(auth.authenticate(
            "anon",
            &Credentials {
                password: None,
                certificate_chain: None,
                source_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            },
        ));
        assert!(matches!(denied_ip, Err(AuthenticationError::BadPassword)));
        // Allowed IP, blocked by max_clients
        let denied_limit = rt.block_on(auth.authenticate(
            "anon",
            &Credentials {
                password: None,
                certificate_chain: None,
                source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            },
        ));
        assert!(matches!(
            denied_limit,
            Err(AuthenticationError::BadPassword)
        ));
    }

    #[test]
    fn test_hash_and_verify_password() {
        let hash = hash_password("S3cur3!Pass").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password_hash("S3cur3!Pass", &hash).is_ok());
        assert!(verify_password_hash("wrong", &hash).is_err());
    }

    #[test]
    fn test_config_parse_and_validate() {
        let hash = hash_password("demo-pass").unwrap();
        let toml_str = format!(
            r#"
bind_addr = "127.0.0.1:2121"
greeting = "Test Server"
[passive_ports]
min = 50000
max = 50050
[[users]]
username = "alice"
password_hash = "{hash}"
root_dir = "./tmp-ftp"
readonly = true
"#
        );
        let cfg = ServerConfig::from_toml_str(&toml_str).unwrap();
        assert_eq!(cfg.users.len(), 1);
        assert!(cfg.users[0].readonly);
        assert!(cfg.validate(false).is_ok());
    }

    #[test]
    fn test_config_rejects_bad_passive_ports_and_plaintext_pass() {
        let bad_ports = r#"
[passive_ports]
min = 50100
max = 50000
[[users]]
username = "anon"
anonymous = true
root_dir = "./tmp"
"#;
        let cfg = ServerConfig::from_toml_str(bad_ports).unwrap();
        assert!(cfg.validate(false).is_err());

        let bad_hash = r#"
[[users]]
username = "bob"
password_hash = "plaintext-not-allowed"
root_dir = "./tmp"
"#;
        let cfg2 = ServerConfig::from_toml_str(bad_hash).unwrap();
        assert!(cfg2.validate(false).is_err());
    }

    #[test]
    fn test_config_rejects_duplicate_users_and_bad_bind_addr() {
        let dup_users = r#"
bind_addr = "127.0.0.1:2121"
[[users]]
username = "alice"
anonymous = true
root_dir = "./tmp-a"
[[users]]
username = "alice"
anonymous = true
root_dir = "./tmp-b"
"#;
        let cfg = ServerConfig::from_toml_str(dup_users).unwrap();
        assert!(cfg.validate(false).is_err());

        let bad_bind = r#"
bind_addr = "not-a-socket-addr"
[[users]]
username = "anon"
anonymous = true
root_dir = "./tmp"
"#;
        let cfg2 = ServerConfig::from_toml_str(bad_bind).unwrap();
        assert!(cfg2.validate(false).is_err());
    }

    #[test]
    fn test_rate_limiter_blocks_and_resets() {
        let limiter = LoginRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let t0 = Instant::now();
        for _ in 0..(MAX_FAILED_ATTEMPTS - 1) {
            assert!(limiter.record_failure(ip, t0).is_none());
            assert!(!limiter.is_blocked(ip, t0));
        }
        assert!(limiter.record_failure(ip, t0).is_some());
        assert!(limiter.is_blocked(ip, t0));
        assert!(!limiter.is_blocked(ip, t0 + LOCKOUT_DURATION + Duration::from_secs(1)));

        // Reset on success
        limiter.record_failure(ip, t0);
        limiter.record_success(ip);
        assert!(!limiter.is_blocked(ip, t0));
    }

    #[test]
    fn test_per_user_fs_enforces_readonly() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let entry = UserEntry {
            username: "reader".into(),
            password_hash: String::new(),
            root_dir: tmp.path().to_path_buf(),
            readonly: true,
            anonymous: true,
        };
        let fs = PerUserFs::from_users(&[entry]).unwrap();
        let user = FerrumUser {
            username: "reader".into(),
            readonly: true,
        };
        assert!(rt.block_on(fs.mkd(&user, "/nope")).is_err());
        assert!(rt.block_on(fs.del(&user, "/nope")).is_err());
        assert!(rt.block_on(fs.rmd(&user, "/nope")).is_err());
        assert!(rt.block_on(fs.rename(&user, "/a", "/b")).is_err());
    }
}
