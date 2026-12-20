use std::fmt;
use std::sync::Arc;

use super::{FileSystem, VfsError};
use crate::core::vault::SecretString;

/// Connection configuration for optional SMB support (gated behind `--features smb`).
#[derive(Clone)]
pub struct SmbConfig {
    pub host: String,
    pub port: u16,
    pub share: String,
    pub domain: Option<String>,
    pub username: String,
    pub password: Option<SecretString>,
}

impl fmt::Debug for SmbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("share", &self.share)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Connect to an SMB share. Returns `VfsError::Unsupported` unless compiled with `--features smb`.
#[cfg(not(feature = "smb"))]
pub async fn connect_smb(_config: SmbConfig) -> Result<Arc<dyn FileSystem>, VfsError> {
    Err(VfsError::Unsupported(
        "SMB support is disabled in this build (recompile with --features smb)".into(),
    ))
}

#[cfg(feature = "smb")]
mod enabled {
    use async_trait::async_trait;

    use super::*;
    use crate::core::vfs::{
        BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, Protocol, VfsPath,
    };

    /// Feature-gated SMB adapter boundary.
    pub struct SmbFs {
        _config: SmbConfig,
    }

    #[async_trait]
    impl FileSystem for SmbFs {
        fn scheme(&self) -> Protocol {
            Protocol::Smb
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities {
                supports_resume: true,
                supports_server_side_move: true,
                supports_permissions: false,
                supports_symlinks: false,
            }
        }

        async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
            Ok(vec![VfsPath::remote("/")])
        }

        async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                path
            )))
        }

        async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                path
            )))
        }

        async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                path
            )))
        }

        async fn remove(&self, path: &VfsPath, _recursive: bool) -> Result<(), VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                path
            )))
        }

        async fn rename(&self, from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                from
            )))
        }

        async fn open_read(
            &self,
            path: &VfsPath,
            _offset: u64,
        ) -> Result<BoxAsyncRead, VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                path
            )))
        }

        async fn open_write(
            &self,
            path: &VfsPath,
            _total_size: Option<u64>,
            _offset: u64,
        ) -> Result<BoxAsyncWrite, VfsError> {
            Err(VfsError::Unsupported(format!(
                "SMB backend transport not yet wired for {}",
                path
            )))
        }

        async fn disconnect(&self) -> Result<(), VfsError> {
            Ok(())
        }
    }

    pub async fn connect_smb(config: SmbConfig) -> Result<Arc<dyn FileSystem>, VfsError> {
        Ok(Arc::new(SmbFs { _config: config }))
    }
}

#[cfg(feature = "smb")]
pub use enabled::connect_smb;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_smb_feature_gate_behavior() {
        let cfg = SmbConfig {
            host: "nas.local".into(),
            port: 445,
            share: "media".into(),
            domain: None,
            username: "guest".into(),
            password: Some(SecretString::new("secret")),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret"));
        assert!(dbg.contains("[REDACTED]"));

        let res = connect_smb(cfg).await;
        #[cfg(not(feature = "smb"))]
        assert!(matches!(res, Err(VfsError::Unsupported(_))));
        #[cfg(feature = "smb")]
        assert!(res.is_ok());
    }
}
