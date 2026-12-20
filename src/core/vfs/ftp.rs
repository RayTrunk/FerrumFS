use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use rustls::{ClientConfig, RootCertStore};
use suppaftp::FtpError;
use suppaftp::list::File as FtpListFile;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use super::{
    BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, EntryKind, FileSystem, Protocol, VfsError,
    VfsPath,
};
use crate::core::vault::SecretString;

/// TLS mode for FTP / FTPS connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FtpTlsMode {
    Plain,
    Explicit,
    Implicit,
}

impl FtpTlsMode {
    pub fn default_port(self) -> u16 {
        match self {
            FtpTlsMode::Plain | FtpTlsMode::Explicit => 21,
            FtpTlsMode::Implicit => 990,
        }
    }

    pub fn protocol(self) -> Protocol {
        match self {
            FtpTlsMode::Plain => Protocol::Ftp,
            FtpTlsMode::Explicit => Protocol::FtpsExplicit,
            FtpTlsMode::Implicit => Protocol::FtpsImplicit,
        }
    }
}

/// Connection configuration for `FtpFs`.
#[derive(Clone)]
pub struct FtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: SecretString,
    pub tls_mode: FtpTlsMode,
}

impl fmt::Debug for FtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls_mode", &self.tls_mode)
            .finish()
    }
}

/// Pure-Rust FTP / FTPS (Explicit & Implicit TLS) backend using `suppaftp` + `rustls`.
pub struct FtpFs {
    stream: Arc<Mutex<AsyncRustlsFtpStream>>,
    tls_mode: FtpTlsMode,
}

impl FtpFs {
    pub async fn connect(config: FtpConfig) -> Result<Self, VfsError> {
        let addr = format!("{}:{}", config.host, config.port);
        let mut ftp = match config.tls_mode {
            FtpTlsMode::Plain => AsyncRustlsFtpStream::connect(&addr)
                .await
                .map_err(|e| Self::map_ftp_err(&addr, e))?,
            FtpTlsMode::Explicit => {
                let plain = AsyncRustlsFtpStream::connect(&addr)
                    .await
                    .map_err(|e| Self::map_ftp_err(&addr, e))?;
                let connector = build_rustls_connector();
                plain
                    .into_secure(connector, &config.host)
                    .await
                    .map_err(|e| Self::map_ftp_err(&addr, e))?
            }
            FtpTlsMode::Implicit => {
                let connector = build_rustls_connector();
                AsyncRustlsFtpStream::connect_secure_implicit(&addr, connector, &config.host)
                    .await
                    .map_err(|e| Self::map_ftp_err(&addr, e))?
            }
        };

        ftp.login(config.username.as_str(), config.password.expose())
            .await
            .map_err(|e| VfsError::AuthFailed(e.to_string()))?;
        ftp.transfer_type(suppaftp::types::FileType::Binary)
            .await
            .map_err(|e| Self::map_ftp_err(&addr, e))?;

        Ok(Self {
            stream: Arc::new(Mutex::new(ftp)),
            tls_mode: config.tls_mode,
        })
    }

    fn map_ftp_err(target: &str, err: FtpError) -> VfsError {
        match err {
            FtpError::ConnectionError(e) => VfsError::ConnectionLost(format!("{target}: {e}")),
            FtpError::UnexpectedResponse(resp) => {
                let code = resp.status.code();
                match code {
                    530 => VfsError::AuthFailed(resp.to_string()),
                    550 => VfsError::NotFound(target.to_string()),
                    _ => VfsError::Protocol(format!("FTP {code}: {resp}")),
                }
            }
            other => VfsError::Protocol(other.to_string()),
        }
    }
}

fn build_rustls_connector() -> AsyncRustlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    AsyncRustlsConnector::from(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// Parse an FTP `LIST` line into a FerrumFS `Entry`.
pub fn parse_ftp_list_line(parent: &VfsPath, line: &str) -> Option<Entry> {
    let parsed = FtpListFile::from_str(line).ok()?;
    let name = parsed.name().to_string();
    if name == "." || name == ".." {
        return None;
    }
    let kind = if parsed.is_symlink() {
        EntryKind::Symlink {
            target: parsed.symlink().map(|p| p.to_string_lossy().into_owned()),
        }
    } else if parsed.is_directory() {
        EntryKind::Dir
    } else {
        EntryKind::File
    };
    Some(Entry {
        is_hidden: name.starts_with('.'),
        path: parent.join(&name),
        name,
        kind,
        size: parsed.size() as u64,
        modified: Some(parsed.modified()),
        permissions: None,
    })
}

#[async_trait]
impl FileSystem for FtpFs {
    fn scheme(&self) -> Protocol {
        self.tls_mode.protocol()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_resume: true,
            supports_server_side_move: true,
            supports_permissions: false,
            supports_symlinks: true,
        }
    }

    async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
        Ok(vec![VfsPath::remote("/")])
    }

    async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
        let mut ftp = self.stream.lock().await;
        let lines = ftp
            .list(Some(path.as_str()))
            .await
            .map_err(|e| Self::map_ftp_err(path.as_str(), e))?;
        let mut entries: Vec<Entry> = lines
            .iter()
            .filter_map(|line| parse_ftp_list_line(path, line))
            .collect();
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
        let mut ftp = self.stream.lock().await;
        let size = ftp
            .size(path.as_str())
            .await
            .map_err(|e| Self::map_ftp_err(path.as_str(), e))?;
        let modified = ftp.mdtm(path.as_str()).await.ok().map(|dt| {
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(dt.and_utc().timestamp().max(0) as u64)
        });
        let name = path.file_name().unwrap_or("/").to_string();
        Ok(Entry {
            is_hidden: name.starts_with('.'),
            name,
            path: path.clone(),
            kind: EntryKind::File,
            size: size as u64,
            modified,
            permissions: None,
        })
    }

    async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
        let mut ftp = self.stream.lock().await;
        ftp.mkdir(path.as_str())
            .await
            .map_err(|e| Self::map_ftp_err(path.as_str(), e))
    }

    async fn remove(&self, path: &VfsPath, recursive: bool) -> Result<(), VfsError> {
        if recursive {
            let children = self.list_dir(path).await.unwrap_or_default();
            for child in children {
                self.remove(&child.path, child.is_dir()).await?;
            }
        }
        let mut ftp = self.stream.lock().await;
        if ftp.rm(path.as_str()).await.is_ok() {
            return Ok(());
        }
        ftp.rmdir(path.as_str())
            .await
            .map_err(|e| Self::map_ftp_err(path.as_str(), e))
    }

    async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        let mut ftp = self.stream.lock().await;
        ftp.rename(from.as_str(), to.as_str())
            .await
            .map_err(|e| Self::map_ftp_err(from.as_str(), e))
    }

    async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError> {
        let mut ftp = self.stream.lock().await;
        if offset > 0 {
            ftp.resume_transfer(offset as usize)
                .await
                .map_err(|e| Self::map_ftp_err(path.as_str(), e))?;
        }
        let mut data_stream = ftp
            .retr_as_stream(path.as_str())
            .await
            .map_err(|e| Self::map_ftp_err(path.as_str(), e))?;
        let mut buf = Vec::new();
        data_stream
            .read_to_end(&mut buf)
            .await
            .map_err(VfsError::Io)?;
        ftp.finalize_retr_stream(data_stream)
            .await
            .map_err(|e| Self::map_ftp_err(path.as_str(), e))?;

        Ok(Box::pin(std::io::Cursor::new(buf)))
    }

    async fn open_write(
        &self,
        path: &VfsPath,
        _total_size: Option<u64>,
        offset: u64,
    ) -> Result<BoxAsyncWrite, VfsError> {
        let stream_arc = self.stream.clone();
        let path_owned = path.clone();

        Ok(Box::pin(super::s3::BufferedHttpPutWriter::new(
            move |payload: bytes::Bytes| async move {
                let mut ftp = stream_arc.lock().await;
                if offset > 0 {
                    ftp.resume_transfer(offset as usize)
                        .await
                        .map_err(|e| Self::map_ftp_err(path_owned.as_str(), e))?;
                }
                let mut writer = ftp
                    .put_with_stream(path_owned.as_str())
                    .await
                    .map_err(|e| Self::map_ftp_err(path_owned.as_str(), e))?;
                writer.write_all(&payload).await.map_err(VfsError::Io)?;
                ftp.finalize_put_stream(writer)
                    .await
                    .map_err(|e| Self::map_ftp_err(path_owned.as_str(), e))?;
                Ok(())
            },
        )))
    }

    async fn disconnect(&self) -> Result<(), VfsError> {
        let mut ftp = self.stream.lock().await;
        let _ = ftp.quit().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ftp_listing_parser_and_tls_modes() {
        assert_eq!(FtpTlsMode::Plain.default_port(), 21);
        assert_eq!(FtpTlsMode::Explicit.default_port(), 21);
        assert_eq!(FtpTlsMode::Implicit.default_port(), 990);
        assert_eq!(FtpTlsMode::Explicit.protocol(), Protocol::FtpsExplicit);

        let root = VfsPath::remote("/pub");
        let file_line = "-rw-r--r-- 1 owner group 4096 Dec 20 10:00 report.pdf";
        let dir_line = "drwxr-xr-x 2 owner group 4096 Dec 20 10:00 archive";

        let file_entry = parse_ftp_list_line(&root, file_line).expect("should parse file");
        assert!(file_entry.is_file());
        assert_eq!(file_entry.name, "report.pdf");
        assert_eq!(file_entry.size, 4096);
        assert_eq!(file_entry.path, VfsPath::remote("/pub/report.pdf"));

        let dir_entry = parse_ftp_list_line(&root, dir_line).expect("should parse dir");
        assert!(dir_entry.is_dir());
        assert_eq!(dir_entry.name, "archive");
    }
}
