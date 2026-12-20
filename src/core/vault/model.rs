use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::core::vfs::Protocol;

/// Sensitive string stored in `Zeroizing<String>` that redacts itself in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}

/// Authentication method associated with a bookmark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMethod {
    Anonymous,
    Prompt,
    Password(SecretString),
    PrivateKey {
        key_path: Option<String>,
        embedded_key_id: Option<Uuid>,
        passphrase: Option<SecretString>,
    },
    SshAgent,
    S3Credentials {
        access_key_id: String,
        secret_access_key: SecretString,
        session_token: Option<SecretString>,
    },
}

/// Protocol-specific optional parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolExtras {
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_force_path_style: bool,
    pub webdav_base_path: Option<String>,
    pub tls_skip_verify: bool,
    pub smb_share: Option<String>,
}

/// A saved connection bookmark inside the encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: Uuid,
    pub name: String,
    pub folder: Vec<String>,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub initial_path: Option<String>,
    pub auth: AuthMethod,
    pub extra: ProtocolExtras,
}

impl Bookmark {
    pub fn new(
        name: impl Into<String>,
        protocol: Protocol,
        host: impl Into<String>,
        username: impl Into<String>,
        auth: AuthMethod,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            folder: Vec::new(),
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            username: username.into(),
            initial_path: None,
            auth,
            extra: ProtocolExtras::default(),
        }
    }
}

/// An SSH private key embedded directly inside the encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSshKey {
    pub id: Uuid,
    pub label: String,
    pub private_key_pem: SecretString,
    pub passphrase: Option<SecretString>,
}

/// Vault-level security settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// Auto-lock timeout in minutes (`Some(5)`, `Some(15)`, `Some(30)`, or `None` to disable).
    pub auto_lock_minutes: Option<u32>,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: Some(15),
        }
    }
}

/// Root payload serialized as UTF-8 JSON inside the XChaCha20-Poly1305 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultData {
    pub schema_version: u32,
    pub bookmarks: Vec<Bookmark>,
    pub ssh_keys: Vec<StoredSshKey>,
    pub settings: VaultSettings,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            schema_version: 1,
            bookmarks: Vec::new(),
            ssh_keys: Vec::new(),
            settings: VaultSettings::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_string_debug_redacted() {
        let bm = Bookmark::new(
            "Prod SSH",
            Protocol::Sftp,
            "prod.example.com",
            "deploy",
            AuthMethod::Password(SecretString::new("UltraSecretPass!99")),
        );
        let dbg = format!("{bm:?}");
        assert!(!dbg.contains("UltraSecretPass!99"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
