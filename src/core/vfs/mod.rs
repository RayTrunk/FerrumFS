pub mod ftp;
mod io;
pub mod local;
pub mod registry;
pub mod s3;
pub mod sftp;
pub mod smb;
pub mod ssh_config;
pub mod webdav;

use std::fmt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

pub use ftp::{FtpConfig, FtpFs, FtpTlsMode};
pub use local::LocalFs;
pub use registry::{ConnectionRegistry, SessionId};
pub use s3::{S3Config, S3Fs};
pub use sftp::{HostKeyPolicy, SftpConfig, SftpFs, SshAuth};
pub use smb::{SmbConfig, connect_smb};
pub use ssh_config::{SshHostConfig, parse_ssh_config};
pub use webdav::{WebDavAuth, WebDavConfig, WebDavFs};

/// Boxed async reader returned by `FileSystem::open_read`.
pub type BoxAsyncRead = Pin<Box<dyn AsyncRead + Send + Unpin>>;

/// Boxed async writer returned by `FileSystem::open_write`.
pub type BoxAsyncWrite = Pin<Box<dyn AsyncWrite + Send + Unpin>>;

/// Supported VFS protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Local,
    Sftp,
    Scp,
    Ftp,
    FtpsExplicit,
    FtpsImplicit,
    S3,
    WebDav,
    WebDavs,
    Smb,
}

impl Protocol {
    /// Default network port for the protocol (`0` for `Local`).
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Local => 0,
            Protocol::Sftp | Protocol::Scp => 22,
            Protocol::Ftp | Protocol::FtpsExplicit => 21,
            Protocol::FtpsImplicit => 990,
            Protocol::S3 | Protocol::WebDavs => 443,
            Protocol::WebDav => 80,
            Protocol::Smb => 445,
        }
    }
}

/// Normalized path representation for both local OS filesystems and remote POSIX-style VFS.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VfsPath {
    inner: String,
    is_local: bool,
}

impl VfsPath {
    /// Create a normalized remote POSIX path (always starts with `/`, no trailing `/` except root).
    pub fn remote(raw: impl AsRef<str>) -> Self {
        let raw = raw.as_ref().replace('\\', "/");
        let mut segments: Vec<&str> = Vec::new();
        for part in raw.split('/') {
            match part {
                "" | "." => continue,
                ".." => {
                    segments.pop();
                }
                seg => segments.push(seg),
            }
        }
        let inner = if segments.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segments.join("/"))
        };
        Self {
            inner,
            is_local: false,
        }
    }

    /// Create a local OS path preserving platform semantics (including Windows drive letters).
    pub fn local(path: impl AsRef<Path>) -> Self {
        Self {
            inner: path.as_ref().to_string_lossy().into_owned(),
            is_local: true,
        }
    }

    /// Returns whether this path targets a local OS filesystem.
    pub fn is_local(&self) -> bool {
        self.is_local
    }

    /// Underlying UTF-8 path string.
    pub fn as_str(&self) -> &str {
        &self.inner
    }

    /// Convert to `PathBuf` (primarily for local filesystem operations).
    pub fn to_path_buf(&self) -> PathBuf {
        PathBuf::from(&self.inner)
    }

    /// Join a single child segment or relative subpath onto this path.
    pub fn join(&self, segment: &str) -> Self {
        if self.is_local {
            let joined = Path::new(&self.inner).join(segment);
            Self::local(joined)
        } else {
            let trimmed = segment.trim_start_matches('/');
            if self.inner == "/" {
                Self::remote(format!("/{trimmed}"))
            } else {
                Self::remote(format!("{}/{trimmed}", self.inner))
            }
        }
    }

    /// Return the parent directory path, or `None` if already at root.
    pub fn parent(&self) -> Option<Self> {
        if self.is_local {
            Path::new(&self.inner).parent().and_then(|p| {
                let s = p.to_string_lossy();
                if s.is_empty() || s == self.inner {
                    None
                } else {
                    Some(Self::local(p))
                }
            })
        } else if self.inner == "/" {
            None
        } else {
            match self.inner.rfind('/') {
                Some(0) => Some(Self::remote("/")),
                Some(idx) => Some(Self {
                    inner: self.inner[..idx].to_string(),
                    is_local: false,
                }),
                None => None,
            }
        }
    }

    /// Return the final path component (file or directory name).
    pub fn file_name(&self) -> Option<&str> {
        if self.is_local {
            Path::new(&self.inner)
                .file_name()
                .and_then(|os| os.to_str())
        } else if self.inner == "/" {
            None
        } else {
            self.inner.rsplit('/').next().filter(|s| !s.is_empty())
        }
    }
}

impl fmt::Display for VfsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

/// Kind of filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Dir,
    Symlink { target: Option<String> },
}

/// Unified directory/file metadata entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub path: VfsPath,
    pub kind: EntryKind,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub permissions: Option<u32>,
    pub is_hidden: bool,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        matches!(self.kind, EntryKind::Dir)
    }

    pub fn is_file(&self) -> bool {
        matches!(self.kind, EntryKind::File)
    }
}

/// Feature flags advertised by each `FileSystem` backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub supports_resume: bool,
    pub supports_server_side_move: bool,
    pub supports_permissions: bool,
    pub supports_symlinks: bool,
}

/// Typed VFS error hierarchy.
#[derive(Debug, Error)]
pub enum VfsError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("connection lost: {0}")]
    ConnectionLost(String),
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl VfsError {
    /// Returns true if the error is likely transient and safe to auto-retry.
    pub fn is_transient(&self) -> bool {
        matches!(self, VfsError::ConnectionLost(_) | VfsError::Timeout(_))
    }
}

/// Unified asynchronous Virtual File System trait implemented by every protocol backend.
#[async_trait]
pub trait FileSystem: Send + Sync {
    fn scheme(&self) -> Protocol;
    fn capabilities(&self) -> Capabilities;

    async fn roots(&self) -> Result<Vec<VfsPath>, VfsError>;
    async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError>;
    async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError>;
    async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError>;
    async fn remove(&self, path: &VfsPath, recursive: bool) -> Result<(), VfsError>;
    async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError>;

    async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError>;
    async fn open_write(
        &self,
        path: &VfsPath,
        total_size: Option<u64>,
        offset: u64,
    ) -> Result<BoxAsyncWrite, VfsError>;

    async fn disconnect(&self) -> Result<(), VfsError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_remote_path_normalization() {
        let p = VfsPath::remote("//a/b//c/");
        assert_eq!(p.as_str(), "/a/b/c");
        assert!(!p.is_local());

        let joined = p.join("file.txt");
        assert_eq!(joined.as_str(), "/a/b/c/file.txt");
        assert_eq!(joined.file_name(), Some("file.txt"));
        assert_eq!(joined.parent(), Some(VfsPath::remote("/a/b/c")));

        let root = VfsPath::remote("/");
        assert_eq!(root.parent(), None);
        assert_eq!(root.file_name(), None);
        assert_eq!(root.join("var"), VfsPath::remote("/var"));
        assert_eq!(VfsPath::remote("/a/b/.."), VfsPath::remote("/a"));
    }

    #[test]
    fn test_local_path_join_and_parent() {
        let base = if cfg!(windows) {
            VfsPath::local(r"C:\Users\demo")
        } else {
            VfsPath::local("/home/demo")
        };
        assert!(base.is_local());
        let child = base.join("notes.txt");
        assert_eq!(child.file_name(), Some("notes.txt"));
        assert_eq!(child.parent(), Some(base));
    }

    #[test]
    fn test_error_transient_classification() {
        assert!(VfsError::ConnectionLost("reset".into()).is_transient());
        assert!(VfsError::Timeout("30s".into()).is_transient());
        assert!(!VfsError::NotFound("/x".into()).is_transient());
        assert!(!VfsError::AuthFailed("bad key".into()).is_transient());
    }
}
