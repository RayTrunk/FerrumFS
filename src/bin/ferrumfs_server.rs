use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use async_trait::async_trait;
use libunftp::ServerBuilder;
use libunftp::auth::{AuthenticationError, Authenticator, Credentials, UserDetail};
use libunftp::options::PassiveHost;
use libunftp::storage::{
    Error as StorageError, ErrorKind, Fileinfo, Result as StorageResult, StorageBackend,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use unftp_sbe_fs::{Filesystem as FsBackend, Meta as FsMeta};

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

impl ServerConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        toml::from_str(input).map_err(|e| format!("Ungültige TOML-Konfiguration: {e}"))
    }

    pub fn validate(&self, check_paths: bool) -> Result<(), String> {
        if self.bind_addr.trim().is_empty() {
            return Err("bind_addr darf nicht leer sein".into());
        }
        if self.passive_ports.min == 0 || self.passive_ports.max <= self.passive_ports.min {
            return Err(format!(
                "Ungültiger passive_ports Bereich: {}..{}",
                self.passive_ports.min, self.passive_ports.max
            ));
        }
        if let Some(ref host) = self.passive_host
            && host.trim().is_empty()
        {
            return Err("passive_host darf nicht leer sein".into());
        }
        if let Some(ref tls) = self.tls
            && check_paths
        {
            if !tls.cert_path.is_file() {
                return Err(format!(
                    "TLS-Zertifikat nicht gefunden: {}",
                    tls.cert_path.display()
                ));
            }
            if !tls.key_path.is_file() {
                return Err(format!(
                    "TLS-Schlüssel nicht gefunden: {}",
                    tls.key_path.display()
                ));
            }
        }
        if self.users.is_empty() {
            return Err("Mindestens ein [[users]] Eintrag ist erforderlich".into());
        }
        for u in &self.users {
            if u.username.trim().is_empty() {
                return Err("Benutzername darf nicht leer sein".into());
            }
            if !u.anonymous && PasswordHash::new(&u.password_hash).is_err() {
                return Err(format!(
                    "Benutzer '{}' hat keinen gültigen Argon2id password_hash (erzeuge einen mit --hash-password)",
                    u.username
                ));
            }
            if check_paths && !u.root_dir.exists() {
                std::fs::create_dir_all(&u.root_dir).map_err(|e| {
                    format!(
                        "root_dir '{}' konnte nicht erstellt werden: {e}",
                        u.root_dir.display()
                    )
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

/// Argon2id-backed authenticator configured from `ferrumfs-server.toml`.
/// Uses a dummy hash on unknown usernames to prevent timing-based user enumeration.
#[derive(Debug)]
struct ConfigAuthenticator {
    users: HashMap<String, UserEntry>,
    dummy_hash: String,
}

impl ConfigAuthenticator {
    fn new(users: Vec<UserEntry>) -> Self {
        let map = users.into_iter().map(|u| (u.username.clone(), u)).collect();
        let dummy_hash = hash_password("ferrumfs-dummy-timing-guard")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        Self {
            users: map,
            dummy_hash,
        }
    }
}

#[async_trait]
impl Authenticator<FerrumUser> for ConfigAuthenticator {
    async fn authenticate(
        &self,
        username: &str,
        creds: &Credentials,
    ) -> Result<FerrumUser, AuthenticationError> {
        let Some(entry) = self.users.get(username) else {
            let candidate = creds.password.as_deref().unwrap_or("");
            let _ = verify_password_hash(candidate, &self.dummy_hash);
            return Err(AuthenticationError::BadPassword);
        };

        if entry.anonymous {
            return Ok(FerrumUser {
                username: entry.username.clone(),
                readonly: entry.readonly,
            });
        }

        let password = creds
            .password
            .as_deref()
            .ok_or(AuthenticationError::BadPassword)?;

        verify_password_hash(password, &entry.password_hash)
            .map_err(|_| AuthenticationError::BadPassword)?;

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
        StorageBackend::put(
            fs.as_ref(),
            &libunftp::auth::DefaultUser,
            input,
            path,
            start_pos,
        )
        .await
    }

    async fn del<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        StorageBackend::del(fs.as_ref(), &libunftp::auth::DefaultUser, path).await
    }

    async fn mkd<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        StorageBackend::mkd(fs.as_ref(), &libunftp::auth::DefaultUser, path).await
    }

    async fn rename<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        from: P,
        to: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        StorageBackend::rename(fs.as_ref(), &libunftp::auth::DefaultUser, from, to).await
    }

    async fn rmd<P: AsRef<Path> + Send + fmt::Debug>(
        &self,
        user: &FerrumUser,
        path: P,
    ) -> StorageResult<()> {
        Self::ensure_writable(user)?;
        let fs = self.backend_for(user)?;
        StorageBackend::rmd(fs.as_ref(), &libunftp::auth::DefaultUser, path).await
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

fn print_help() {
    println!(
        "FerrumFS FTP/FTPS Server V.{} (c) R.Trunk (MIT)\n\n\
         Verwendung:\n  \
           ferrumfs-server [--config <pfad>]       Server starten (Default: ferrumfs-server.toml)\n  \
           ferrumfs-server --init-config [pfad]    Beispiel-Konfiguration erzeugen\n  \
           ferrumfs-server --check-config          Konfiguration prüfen ohne zu starten\n  \
           ferrumfs-server --hash-password         Argon2id-Passwort-Hash für Config erzeugen\n  \
           ferrumfs-server --help                  Diese Hilfe anzeigen",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() {
    if let Err(err) = run_cli().await {
        eprintln!("Fehler: {err}");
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
                eprint!("Passwort eingeben: ");
                let _ = io::stderr().flush();
                let mut buf = String::new();
                io::stdin()
                    .lock()
                    .read_line(&mut buf)
                    .map_err(|e| format!("Lesefehler: {e}"))?;
                let pw = buf.trim_end_matches(&['\r', '\n'][..]);
                if pw.is_empty() {
                    return Err("Leeres Passwort nicht erlaubt".into());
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
                        "Datei '{}' existiert bereits — nicht überschrieben",
                        dest.display()
                    ));
                }
                std::fs::write(&dest, default_config_template())
                    .map_err(|e| format!("Konnte '{}' nicht schreiben: {e}", dest.display()))?;
                println!("Konfigurationsvorlage geschrieben: {}", dest.display());
                return Ok(());
            }
            "--config" | "-c" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Fehlender Pfad nach --config".to_string())?;
                config_path = PathBuf::from(val);
                i += 1;
            }
            "--check-config" => {
                check_only = true;
            }
            other => {
                return Err(format!(
                    "Unbekannte Option: {other} (nutze --help für Hilfe)"
                ));
            }
        }
        i += 1;
    }

    let mut content = String::new();
    std::fs::File::open(&config_path)
        .map_err(|e| {
            format!(
                "Konfiguration '{}' nicht lesbar: {e} (nutze --init-config)",
                config_path.display()
            )
        })?
        .read_to_string(&mut content)
        .map_err(|e| format!("Lesefehler bei '{}': {e}", config_path.display()))?;

    let cfg = ServerConfig::from_toml_str(&content)?;
    cfg.validate(true)?;

    if check_only {
        println!(
            "OK: {} gültig ({} Benutzer, Bind: {}, Passiv: {}..={})",
            config_path.display(),
            cfg.users.len(),
            cfg.bind_addr,
            cfg.passive_ports.min,
            cfg.passive_ports.max
        );
        return Ok(());
    }

    let storage = PerUserFs::from_users(&cfg.users)?;
    let storage_clone = storage.clone();
    let auth = Arc::new(ConfigAuthenticator::new(cfg.users.clone()));

    let greeting: &'static str = Box::leak(cfg.greeting.clone().into_boxed_str());
    let mut builder =
        ServerBuilder::with_authenticator(Box::new(move || storage_clone.clone()), auth)
            .greeting(greeting)
            .passive_ports(cfg.passive_ports.min..cfg.passive_ports.max);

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
        .map_err(|e| format!("Server-Initialisierung fehlgeschlagen: {e}"))?;

    println!(
        "FerrumFS FTP{} Server V.{} läuft auf {} ({} Benutzer)",
        if cfg.tls.is_some() { "S" } else { "" },
        env!("CARGO_PKG_VERSION"),
        cfg.bind_addr,
        cfg.users.len()
    );

    server
        .listen(cfg.bind_addr)
        .await
        .map_err(|e| format!("Server-Fehler: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authenticator_returns_bad_password_for_unknown_user() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let auth = ConfigAuthenticator::new(vec![]);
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
}
