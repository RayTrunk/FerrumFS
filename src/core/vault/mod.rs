pub mod crypto;
pub mod model;
pub mod session;

use thiserror::Error;

pub use crypto::{
    HEADER_LEN, KdfParams, VAULT_MAGIC, VAULT_VERSION, decrypt_vault, encrypt_vault,
    load_vault_file, save_vault_atomic,
};
pub use model::{
    AuthMethod, Bookmark, ProtocolExtras, SecretString, StoredSshKey, VaultData, VaultSettings,
};
pub use session::{LockReason, VaultEvent, VaultSession, spawn_lock_watchdog};

/// Errors produced by vault cryptographic and lifecycle operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,
    #[error("invalid passphrase or tampered vault data")]
    InvalidPassphrase,
    #[error("corrupted vault header: {0}")]
    CorruptedHeader(String),
    #[error("unsupported vault version: {0}")]
    UnsupportedVersion(u16),
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
