use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;
use uuid::Uuid;

use super::{FileSystem, VfsError};

/// Unique identifier for an active VFS session in `ConnectionRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(Uuid);

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

/// Tracks all active remote `FileSystem` sessions so vault auto-lockout can cleanly disconnect them.
#[derive(Default)]
pub struct ConnectionRegistry {
    sessions: RwLock<HashMap<SessionId, Arc<dyn FileSystem>>>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an active filesystem session and return its `SessionId`.
    pub async fn register(&self, fs: Arc<dyn FileSystem>) -> SessionId {
        let id = SessionId::new();
        self.sessions.write().await.insert(id, fs);
        id
    }

    /// Retrieve an active session by ID.
    pub async fn get(&self, id: SessionId) -> Option<Arc<dyn FileSystem>> {
        self.sessions.read().await.get(&id).cloned()
    }

    /// Remove a session from the registry without calling `disconnect`.
    pub async fn remove(&self, id: SessionId) -> Option<Arc<dyn FileSystem>> {
        self.sessions.write().await.remove(&id)
    }

    /// Number of currently registered active sessions.
    pub async fn active_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Drain all registered sessions and invoke `disconnect()` on each one.
    pub async fn disconnect_all(&self) -> Vec<(SessionId, Result<(), VfsError>)> {
        let drained: Vec<(SessionId, Arc<dyn FileSystem>)> = {
            let mut guard = self.sessions.write().await;
            guard.drain().collect()
        };

        let mut results = Vec::with_capacity(drained.len());
        for (id, fs) in drained {
            let res = fs.disconnect().await;
            results.push((id, res));
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::core::vfs::{BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, Protocol, VfsPath};

    struct MockFs {
        disconnected: Arc<AtomicBool>,
    }

    #[async_trait]
    impl FileSystem for MockFs {
        fn scheme(&self) -> Protocol {
            Protocol::Sftp
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
            Ok(vec![VfsPath::remote("/")])
        }
        async fn list_dir(&self, _path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
            Ok(vec![])
        }
        async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
            Err(VfsError::NotFound(path.to_string()))
        }
        async fn mkdir(&self, _path: &VfsPath) -> Result<(), VfsError> {
            Ok(())
        }
        async fn remove(&self, _path: &VfsPath, _recursive: bool) -> Result<(), VfsError> {
            Ok(())
        }
        async fn rename(&self, _from: &VfsPath, _to: &VfsPath) -> Result<(), VfsError> {
            Ok(())
        }
        async fn open_read(&self, path: &VfsPath, _offset: u64) -> Result<BoxAsyncRead, VfsError> {
            Err(VfsError::NotFound(path.to_string()))
        }
        async fn open_write(
            &self,
            path: &VfsPath,
            _total_size: Option<u64>,
            _offset: u64,
        ) -> Result<BoxAsyncWrite, VfsError> {
            Err(VfsError::NotFound(path.to_string()))
        }
        async fn disconnect(&self) -> Result<(), VfsError> {
            self.disconnected.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_registry_disconnect_all() {
        let reg = ConnectionRegistry::new();
        let flag1 = Arc::new(AtomicBool::new(false));
        let flag2 = Arc::new(AtomicBool::new(false));

        let id1 = reg
            .register(Arc::new(MockFs {
                disconnected: flag1.clone(),
            }))
            .await;
        let id2 = reg
            .register(Arc::new(MockFs {
                disconnected: flag2.clone(),
            }))
            .await;

        assert_eq!(reg.active_count().await, 2);
        assert!(reg.get(id1).await.is_some());
        assert!(reg.get(id2).await.is_some());

        let results = reg.disconnect_all().await;
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|(_, r)| r.is_ok()));
        assert_eq!(reg.active_count().await, 0);
        assert!(flag1.load(Ordering::SeqCst));
        assert!(flag2.load(Ordering::SeqCst));
    }
}
