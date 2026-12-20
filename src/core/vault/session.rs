use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{RwLock, broadcast};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::crypto::{
    KdfParams, SALT_LEN, decrypt_vault, derive_key, encrypt_vault_with_key, load_vault_file,
    random_salt, save_vault_atomic,
};
use super::{VaultData, VaultError};
use crate::core::vfs::ConnectionRegistry;

/// Reason the vault was locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    Manual,
    Inactivity,
}

/// Lifecycle events emitted by `VaultSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultEvent {
    Unlocked,
    Locked(LockReason),
}

struct UnlockedState {
    key: Zeroizing<[u8; 32]>,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    data: VaultData,
    path: PathBuf,
    last_activity: Instant,
    timeout_override: Option<Duration>,
}

enum VaultState {
    Locked,
    Unlocked(Box<UnlockedState>),
}

/// Manages the encrypted vault lifecycle, RAM zeroization on lock, and automatic disconnection
/// of all active remote VFS sessions via `ConnectionRegistry`.
pub struct VaultSession {
    state: RwLock<VaultState>,
    registry: Arc<ConnectionRegistry>,
    events: broadcast::Sender<VaultEvent>,
}

impl VaultSession {
    pub fn new(registry: Arc<ConnectionRegistry>) -> Self {
        let (events, _) = broadcast::channel(32);
        Self {
            state: RwLock::new(VaultState::Locked),
            registry,
            events,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<VaultEvent> {
        self.events.subscribe()
    }

    pub async fn is_unlocked(&self) -> bool {
        matches!(*self.state.read().await, VaultState::Unlocked(_))
    }

    /// Create a new vault file at `path`, encrypt it immediately, and keep the session unlocked.
    pub async fn create(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<(), VaultError> {
        let path = path.as_ref().to_path_buf();
        let salt = random_salt();
        let key = derive_key(passphrase, &salt, kdf)?;
        let data = VaultData::default();
        let encrypted = encrypt_vault_with_key(&data, &key, salt, kdf)?;
        save_vault_atomic(&path, &encrypted)?;

        let mut guard = self.state.write().await;
        *guard = VaultState::Unlocked(Box::new(UnlockedState {
            key,
            kdf,
            salt,
            data,
            path,
            last_activity: Instant::now(),
            timeout_override: None,
        }));
        let _ = self.events.send(VaultEvent::Unlocked);
        Ok(())
    }

    /// Unlock an existing `.ffsvault` file from disk.
    pub async fn unlock(&self, path: impl AsRef<Path>, passphrase: &str) -> Result<(), VaultError> {
        let path = path.as_ref().to_path_buf();
        let bytes = load_vault_file(&path)?;
        let (data, key, header) = decrypt_vault(&bytes, passphrase)?;

        let mut guard = self.state.write().await;
        *guard = VaultState::Unlocked(Box::new(UnlockedState {
            key,
            kdf: header.kdf,
            salt: header.salt,
            data,
            path,
            last_activity: Instant::now(),
            timeout_override: None,
        }));
        let _ = self.events.send(VaultEvent::Unlocked);
        Ok(())
    }

    /// Persist the currently unlocked vault atomically with a fresh 24-byte nonce.
    pub async fn save(&self) -> Result<(), VaultError> {
        let (encrypted, path) = {
            let mut guard = self.state.write().await;
            let VaultState::Unlocked(ref mut st) = *guard else {
                return Err(VaultError::Locked);
            };
            st.last_activity = Instant::now();
            let encrypted = encrypt_vault_with_key(&st.data, &st.key, st.salt, st.kdf)?;
            (encrypted, st.path.clone())
        };
        save_vault_atomic(&path, &encrypted)
    }

    /// Update the inactivity timestamp (call on user interaction).
    pub async fn touch(&self) {
        let mut guard = self.state.write().await;
        if let VaultState::Unlocked(ref mut st) = *guard {
            st.last_activity = Instant::now();
        }
    }

    /// Read-only access to the unlocked `VaultData`.
    pub async fn with_data<F, R>(&self, f: F) -> Result<R, VaultError>
    where
        F: FnOnce(&VaultData) -> R,
    {
        let mut guard = self.state.write().await;
        let VaultState::Unlocked(ref mut st) = *guard else {
            return Err(VaultError::Locked);
        };
        st.last_activity = Instant::now();
        Ok(f(&st.data))
    }

    /// Mutable access to the unlocked `VaultData`.
    pub async fn with_data_mut<F, R>(&self, f: F) -> Result<R, VaultError>
    where
        F: FnOnce(&mut VaultData) -> R,
    {
        let mut guard = self.state.write().await;
        let VaultState::Unlocked(ref mut st) = *guard else {
            return Err(VaultError::Locked);
        };
        st.last_activity = Instant::now();
        Ok(f(&mut st.data))
    }

    /// Override auto-lock duration (useful for tests or custom UI timers).
    pub async fn set_timeout_override(&self, timeout: Option<Duration>) {
        let mut guard = self.state.write().await;
        if let VaultState::Unlocked(ref mut st) = *guard {
            st.timeout_override = timeout;
        }
    }

    /// Lock the vault: drops & zeroizes the master key and all secrets in RAM,
    /// disconnects every active remote VFS session, and emits `VaultEvent::Locked`.
    pub async fn lock(&self, reason: LockReason) {
        let was_unlocked = {
            let mut guard = self.state.write().await;
            let unlocked = matches!(*guard, VaultState::Unlocked(_));
            // Dropping UnlockedState zeroizes `key` and every `SecretString` inside `data`.
            *guard = VaultState::Locked;
            unlocked
        };

        if was_unlocked {
            let _ = self.registry.disconnect_all().await;
            let _ = self.events.send(VaultEvent::Locked(reason));
        }
    }

    /// Check whether inactivity timeout has elapsed and lock if needed.
    pub async fn check_inactivity(&self) -> bool {
        let expired = {
            let guard = self.state.read().await;
            match *guard {
                VaultState::Locked => false,
                VaultState::Unlocked(ref st) => {
                    let limit = st.timeout_override.or_else(|| {
                        st.data
                            .settings
                            .auto_lock_minutes
                            .map(|mins| Duration::from_secs(u64::from(mins) * 60))
                    });
                    limit.is_some_and(|dur| st.last_activity.elapsed() >= dur)
                }
            }
        };

        if expired {
            self.lock(LockReason::Inactivity).await;
            true
        } else {
            false
        }
    }
}

/// Spawn a lightweight background watchdog that enforces vault auto-lockout.
pub fn spawn_lock_watchdog(session: Arc<VaultSession>, check_interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(check_interval);
        loop {
            ticker.tick().await;
            let _ = session.check_inactivity().await;
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use tempfile::TempDir;

    use super::*;
    use crate::core::vfs::{
        BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, FileSystem, Protocol, VfsError, VfsPath,
    };

    struct MockRemoteFs {
        disconnected: Arc<AtomicBool>,
    }

    #[async_trait]
    impl FileSystem for MockRemoteFs {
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
    async fn test_vault_auto_lock_disconnects_sessions() {
        let tmp = TempDir::new().unwrap();
        let vault_path = tmp.path().join("test.ffsvault");

        let registry = Arc::new(ConnectionRegistry::new());
        let disconnected = Arc::new(AtomicBool::new(false));
        registry
            .register(Arc::new(MockRemoteFs {
                disconnected: disconnected.clone(),
            }))
            .await;

        let session = Arc::new(VaultSession::new(registry.clone()));
        let mut rx = session.subscribe();

        session
            .create(&vault_path, "master-pass", KdfParams::testing())
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap(), VaultEvent::Unlocked);
        assert!(session.is_unlocked().await);

        session
            .set_timeout_override(Some(Duration::from_millis(40)))
            .await;

        let handle = spawn_lock_watchdog(session.clone(), Duration::from_millis(15));

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("watchdog should lock vault before timeout")
            .unwrap();
        assert_eq!(ev, VaultEvent::Locked(LockReason::Inactivity));
        assert!(!session.is_unlocked().await);
        assert!(disconnected.load(Ordering::SeqCst));
        assert_eq!(registry.active_count().await, 0);

        handle.abort();
    }
}
