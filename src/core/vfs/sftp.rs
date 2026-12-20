use std::fmt;
use std::io::SeekFrom;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use russh::client::{self, Handle, Handler};
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::{decode_secret_key, load_secret_key, ssh_key};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::io::AsyncSeekExt;
use tokio::sync::Mutex;

use super::{
    BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, EntryKind, FileSystem, Protocol, VfsError,
    VfsPath,
};
use crate::core::vault::SecretString;

/// Authentication credentials for SFTP / SCP sessions.
#[derive(Clone)]
pub enum SshAuth {
    Password(SecretString),
    PrivateKeyFile {
        path: String,
        passphrase: Option<SecretString>,
    },
    PrivateKeyPem {
        pem: SecretString,
        passphrase: Option<SecretString>,
    },
    Agent,
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshAuth::Password(_) => f.write_str("Password([REDACTED])"),
            SshAuth::PrivateKeyFile { path, .. } => f
                .debug_struct("PrivateKeyFile")
                .field("path", path)
                .field("passphrase", &"[REDACTED]")
                .finish(),
            SshAuth::PrivateKeyPem { .. } => f.write_str("PrivateKeyPem([REDACTED])"),
            SshAuth::Agent => f.write_str("Agent"),
        }
    }
}

/// Host key verification strategy.
pub type HostKeyVerifier = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Clone)]
pub enum HostKeyPolicy {
    /// Rejects all unknown host keys unless explicitly approved by the callback (receives SHA256 fingerprint).
    VerifyCallback(HostKeyVerifier),
    /// Accepts any host key (intended strictly for testing or explicit user opt-in).
    AcceptAny,
}

impl fmt::Debug for HostKeyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostKeyPolicy::VerifyCallback(_) => f.write_str("VerifyCallback(<fn>)"),
            HostKeyPolicy::AcceptAny => f.write_str("AcceptAny"),
        }
    }
}

/// Connection configuration for `SftpFs`.
#[derive(Debug, Clone)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub host_key_policy: HostKeyPolicy,
    pub timeout: Duration,
}

struct SshClientHandler {
    policy: HostKeyPolicy,
}

#[async_trait]
impl Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        match &self.policy {
            HostKeyPolicy::AcceptAny => Ok(true),
            HostKeyPolicy::VerifyCallback(cb) => {
                let fp = server_public_key
                    .fingerprint(ssh_key::HashAlg::Sha256)
                    .to_string();
                Ok(cb(&fp))
            }
        }
    }
}

/// Pure-Rust SFTP/SCP VFS backend built on `russh` + `russh-sftp`.
pub struct SftpFs {
    session: Arc<SftpSession>,
    ssh_handle: Mutex<Option<Handle<SshClientHandler>>>,
}

impl SftpFs {
    /// Establish an SSH connection, authenticate, and open the SFTP subsystem.
    pub async fn connect(config: SftpConfig) -> Result<Self, VfsError> {
        let russh_cfg = Arc::new(client::Config {
            inactivity_timeout: Some(config.timeout),
            ..Default::default()
        });
        let handler = SshClientHandler {
            policy: config.host_key_policy,
        };

        let mut handle = tokio::time::timeout(
            config.timeout,
            client::connect(russh_cfg, (config.host.as_str(), config.port), handler),
        )
        .await
        .map_err(|_| VfsError::Timeout(format!("{}:{}", config.host, config.port)))?
        .map_err(|e| VfsError::ConnectionLost(format!("SSH connect failed: {e}")))?;

        let authed = match &config.auth {
            SshAuth::Password(pw) => handle
                .authenticate_password(&config.username, pw.expose())
                .await
                .map_err(|e| VfsError::AuthFailed(e.to_string()))?,
            SshAuth::PrivateKeyFile { path, passphrase } => {
                let key = load_secret_key(path, passphrase.as_ref().map(SecretString::expose))
                    .map_err(|e| VfsError::AuthFailed(format!("key load failed: {e}")))?;
                handle
                    .authenticate_publickey(
                        &config.username,
                        PrivateKeyWithHashAlg::new(Arc::new(key), None)
                            .map_err(|e| VfsError::AuthFailed(e.to_string()))?,
                    )
                    .await
                    .map_err(|e| VfsError::AuthFailed(e.to_string()))?
            }
            SshAuth::PrivateKeyPem { pem, passphrase } => {
                let key =
                    decode_secret_key(pem.expose(), passphrase.as_ref().map(SecretString::expose))
                        .map_err(|e| VfsError::AuthFailed(format!("key decode failed: {e}")))?;
                handle
                    .authenticate_publickey(
                        &config.username,
                        PrivateKeyWithHashAlg::new(Arc::new(key), None)
                            .map_err(|e| VfsError::AuthFailed(e.to_string()))?,
                    )
                    .await
                    .map_err(|e| VfsError::AuthFailed(e.to_string()))?
            }
            SshAuth::Agent => {
                return Err(VfsError::Unsupported(
                    "SSH agent authentication requires a running platform agent socket".into(),
                ));
            }
        };

        if !authed {
            return Err(VfsError::AuthFailed(
                "SSH server rejected credentials".into(),
            ));
        }

        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| VfsError::Protocol(format!("SSH channel open failed: {e}")))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| VfsError::Protocol(format!("SFTP subsystem request failed: {e}")))?;

        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| VfsError::Protocol(format!("SFTP session init failed: {e}")))?;

        Ok(Self {
            session: Arc::new(sftp),
            ssh_handle: Mutex::new(Some(handle)),
        })
    }

    fn attrs_to_entry(name: String, path: VfsPath, attrs: &FileAttributes) -> Entry {
        let kind = if attrs.is_symlink() {
            EntryKind::Symlink { target: None }
        } else if attrs.is_dir() {
            EntryKind::Dir
        } else {
            EntryKind::File
        };
        let modified = attrs
            .mtime
            .map(|secs| UNIX_EPOCH + Duration::from_secs(u64::from(secs)));
        Entry {
            is_hidden: name.starts_with('.'),
            name,
            path,
            kind,
            size: attrs.size.unwrap_or(0),
            modified,
            permissions: attrs.permissions,
        }
    }

    fn map_sftp_err(path: &VfsPath, err: russh_sftp::client::error::Error) -> VfsError {
        let msg = err.to_string();
        let lower = msg.to_ascii_lowercase();
        if lower.contains("no such file") || lower.contains("not found") {
            VfsError::NotFound(path.to_string())
        } else if lower.contains("permission denied") {
            VfsError::PermissionDenied(path.to_string())
        } else if lower.contains("timeout") {
            VfsError::Timeout(path.to_string())
        } else if lower.contains("closed") || lower.contains("eof") {
            VfsError::ConnectionLost(msg)
        } else {
            VfsError::Protocol(msg)
        }
    }
}

#[async_trait]
impl FileSystem for SftpFs {
    fn scheme(&self) -> Protocol {
        Protocol::Sftp
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_resume: true,
            supports_server_side_move: true,
            supports_permissions: true,
            supports_symlinks: true,
        }
    }

    async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
        Ok(vec![VfsPath::remote("/")])
    }

    async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
        let dir = self
            .session
            .read_dir(path.as_str())
            .await
            .map_err(|e| Self::map_sftp_err(path, e))?;

        let mut entries = Vec::new();
        for item in dir {
            let name = item.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let child_path = path.join(&name);
            entries.push(Self::attrs_to_entry(name, child_path, &item.metadata()));
        }
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
        let attrs = self
            .session
            .symlink_metadata(path.as_str())
            .await
            .map_err(|e| Self::map_sftp_err(path, e))?;
        let name = path.file_name().unwrap_or("/").to_string();
        Ok(Self::attrs_to_entry(name, path.clone(), &attrs))
    }

    async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
        self.session
            .create_dir(path.as_str())
            .await
            .map_err(|e| Self::map_sftp_err(path, e))
    }

    async fn remove(&self, path: &VfsPath, recursive: bool) -> Result<(), VfsError> {
        let st = self.stat(path).await?;
        if st.is_dir() {
            if recursive {
                let children = self.list_dir(path).await?;
                for child in children {
                    self.remove(&child.path, true).await?;
                }
            }
            self.session
                .remove_dir(path.as_str())
                .await
                .map_err(|e| Self::map_sftp_err(path, e))
        } else {
            self.session
                .remove_file(path.as_str())
                .await
                .map_err(|e| Self::map_sftp_err(path, e))
        }
    }

    async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        self.session
            .rename(from.as_str(), to.as_str())
            .await
            .map_err(|e| Self::map_sftp_err(from, e))
    }

    async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError> {
        let mut file = self
            .session
            .open(path.as_str())
            .await
            .map_err(|e| Self::map_sftp_err(path, e))?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(VfsError::Io)?;
        }
        Ok(Box::pin(file))
    }

    async fn open_write(
        &self,
        path: &VfsPath,
        _total_size: Option<u64>,
        offset: u64,
    ) -> Result<BoxAsyncWrite, VfsError> {
        let flags = if offset == 0 {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::WRITE
        };
        let mut file = self
            .session
            .open_with_flags(path.as_str(), flags)
            .await
            .map_err(|e| Self::map_sftp_err(path, e))?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(VfsError::Io)?;
        }
        Ok(Box::pin(file))
    }

    async fn disconnect(&self) -> Result<(), VfsError> {
        let _ = self.session.close().await;
        if let Some(handle) = self.ssh_handle.lock().await.take() {
            let _ = handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "Vault locked or closed",
                    "",
                )
                .await;
        }
        Ok(())
    }
}

/// Validate a server SSH host-key SHA-256 fingerprint against a TOFU known-hosts file.
/// - Returns `Ok(true)` if the host matches the recorded fingerprint, or was unknown and is now recorded.
/// - Returns `Ok(false)` if the host is already known with a **different** fingerprint (MITM protection).
pub fn verify_or_record_host_key_in_file(
    path: &std::path::Path,
    host: &str,
    port: u16,
    fingerprint: &str,
) -> std::io::Result<bool> {
    let host_key = format!("[{}]:{}", host.trim().to_ascii_lowercase(), port);
    if path.exists() {
        let content = std::fs::read_to_string(path)?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((saved_host, saved_fp)) = trimmed.split_once(' ')
                && saved_host == host_key
            {
                return Ok(saved_fp.trim() == fingerprint.trim());
            }
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    writeln!(file, "{host_key} {}", fingerprint.trim())?;
    Ok(true)
}

/// Default per-user TOFU known-hosts path (`~/.ssh/ferrumfs_known_hosts`).
pub fn default_known_hosts_path() -> std::path::PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    home.join(".ssh").join("ferrumfs_known_hosts")
}

/// Build a TOFU `HostKeyPolicy::VerifyCallback` backed by `default_known_hosts_path()`.
pub fn tofu_host_key_policy(host: String, port: u16) -> HostKeyPolicy {
    let known_hosts = default_known_hosts_path();
    HostKeyPolicy::VerifyCallback(Arc::new(move |fingerprint| {
        verify_or_record_host_key_in_file(&known_hosts, &host, port, fingerprint).unwrap_or(false)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sftp_config_redacts_secrets() {
        let cfg = SftpConfig {
            host: "prod.example.com".into(),
            port: 22,
            username: "deploy".into(),
            auth: SshAuth::Password(SecretString::new("TopSecretSshPass!")),
            host_key_policy: HostKeyPolicy::AcceptAny,
            timeout: Duration::from_secs(15),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("TopSecretSshPass!"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn test_tofu_known_hosts_accepts_match_and_rejects_mismatch() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("known_hosts");
        let fp1 = "SHA256:AAAA1111BBBB2222";
        let fp2 = "SHA256:EVIL9999MITM0000";

        // First sight: recorded & accepted
        assert!(verify_or_record_host_key_in_file(&file, "prod.example", 22, fp1).unwrap());
        // Repeat sight with same fingerprint: accepted
        assert!(verify_or_record_host_key_in_file(&file, "PROD.EXAMPLE", 22, fp1).unwrap());
        // Changed fingerprint: MUST be rejected
        assert!(!verify_or_record_host_key_in_file(&file, "prod.example", 22, fp2).unwrap());
        // Different port is a distinct entry
        assert!(verify_or_record_host_key_in_file(&file, "prod.example", 2222, fp2).unwrap());
    }
}
