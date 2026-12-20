use std::io::Write;
use std::path::Path;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::{VaultData, VaultError};

/// 4-byte file signature for `.ffsvault`.
pub const VAULT_MAGIC: &[u8; 4] = b"FFSV";
/// Current `.ffsvault` binary format version.
pub const VAULT_VERSION: u16 = 1;
/// KDF algorithm identifier for Argon2id v0x13.
pub const KDF_ARGON2ID: u8 = 1;
/// Salt size in bytes.
pub const SALT_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce size in bytes (192-bit).
pub const NONCE_LEN: usize = 24;
/// Total authenticated header length: 4 + 2 + 1 + 4 + 4 + 4 + 16 + 24 = 59 bytes.
pub const HEADER_LEN: usize = 59;

/// Argon2id key derivation parameters stored in the authenticated header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65_536 KiB = 64 MiB).
    pub m_cost: u32,
    /// Time cost / iterations (default: 3).
    pub t_cost: u32,
    /// Parallelism / lanes (default: 4).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl KdfParams {
    /// Lightweight parameters strictly for fast unit tests.
    #[cfg(test)]
    pub fn testing() -> Self {
        Self {
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Parsed 59-byte vault header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(VAULT_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6] = KDF_ARGON2ID;
        buf[7..11].copy_from_slice(&self.kdf.m_cost.to_le_bytes());
        buf[11..15].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[15..19].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[19..35].copy_from_slice(&self.salt);
        buf[35..59].copy_from_slice(&self.nonce);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < HEADER_LEN {
            return Err(VaultError::CorruptedHeader(
                "file shorter than 59-byte header".into(),
            ));
        }
        if &bytes[0..4] != VAULT_MAGIC {
            return Err(VaultError::CorruptedHeader("invalid magic bytes".into()));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != VAULT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if bytes[6] != KDF_ARGON2ID {
            return Err(VaultError::CorruptedHeader(format!(
                "unsupported KDF id {}",
                bytes[6]
            )));
        }
        let m_cost = u32::from_le_bytes(bytes[7..11].try_into().unwrap());
        let t_cost = u32::from_le_bytes(bytes[11..15].try_into().unwrap());
        let p_cost = u32::from_le_bytes(bytes[15..19].try_into().unwrap());
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[19..35]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[35..59]);

        Ok(Self {
            version,
            kdf: KdfParams {
                m_cost,
                t_cost,
                p_cost,
            },
            salt,
            nonce,
        })
    }
}

/// Derive a 256-bit master key using Argon2id v0x13.
pub fn derive_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| VaultError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| VaultError::KdfFailed(e.to_string()))?;
    Ok(key)
}

/// Generate a fresh random 16-byte salt from `OsRng`.
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Generate a fresh random 24-byte nonce from `OsRng`.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Encrypt `VaultData` using an already-derived key, producing a fresh 24-byte nonce and
/// binding the entire 59-byte header as XChaCha20-Poly1305 AAD.
pub fn encrypt_vault_with_key(
    data: &VaultData,
    key: &[u8; 32],
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<Vec<u8>, VaultError> {
    let header = VaultHeader {
        version: VAULT_VERSION,
        kdf,
        salt,
        nonce: random_nonce(),
    };
    let header_bytes = header.encode();
    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);

    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(&header.nonce);
    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &header_bytes,
            },
        )
        .map_err(|_| VaultError::EncryptionFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Derive a key with a fresh random salt and encrypt `VaultData` into `.ffsvault` bytes.
pub fn encrypt_vault(
    data: &VaultData,
    passphrase: &str,
    kdf: KdfParams,
) -> Result<Vec<u8>, VaultError> {
    let salt = random_salt();
    let key = derive_key(passphrase, &salt, kdf)?;
    encrypt_vault_with_key(data, &key, salt, kdf)
}

/// Decrypt `.ffsvault` bytes with a passphrase, returning `(VaultData, derived_key, header)`.
pub fn decrypt_vault(
    bytes: &[u8],
    passphrase: &str,
) -> Result<(VaultData, Zeroizing<[u8; 32]>, VaultHeader), VaultError> {
    let header = VaultHeader::decode(bytes)?;
    let key = derive_key(passphrase, &header.salt, header.kdf)?;

    let cipher = XChaCha20Poly1305::new((&*key).into());
    let xnonce = XNonce::from_slice(&header.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                xnonce,
                Payload {
                    msg: &bytes[HEADER_LEN..],
                    aad: &bytes[..HEADER_LEN],
                },
            )
            .map_err(|_| VaultError::InvalidPassphrase)?,
    );

    let data: VaultData = serde_json::from_slice(&plaintext)?;
    Ok((data, key, header))
}

/// Atomically persist encrypted vault bytes to `path` using a temp file in the same directory.
/// Sets `0600` permissions on Unix, flushes via `sync_all()`, and atomically replaces `path`.
pub fn save_vault_atomic(path: &Path, encrypted_bytes: &[u8]) -> Result<(), VaultError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }

    tmp.write_all(encrypted_bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| VaultError::Io(e.error))?;
    Ok(())
}

/// Read encrypted `.ffsvault` bytes from disk.
pub fn load_vault_file(path: &Path) -> Result<Vec<u8>, VaultError> {
    Ok(std::fs::read(path)?)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::core::vault::model::{AuthMethod, Bookmark, SecretString};
    use crate::core::vfs::Protocol;

    fn sample_vault() -> VaultData {
        let mut data = VaultData::default();
        data.bookmarks.push(Bookmark::new(
            "Hetzner S3",
            Protocol::S3,
            "fsn1.your-objectstorage.com",
            "access-key",
            AuthMethod::S3Credentials {
                access_key_id: "AKIAEXAMPLE".into(),
                secret_access_key: SecretString::new("SuperSecretS3Key"),
                session_token: None,
            },
        ));
        data
    }

    #[test]
    fn test_default_kdf_params_match_owasp() {
        let params = KdfParams::default();
        assert_eq!(params.m_cost, 65_536);
        assert_eq!(params.t_cost, 3);
        assert_eq!(params.p_cost, 4);
    }

    #[test]
    fn test_vault_encrypt_decrypt_roundtrip() {
        let data = sample_vault();
        let bytes = encrypt_vault(&data, "correct horse battery staple", KdfParams::testing())
            .expect("encrypt should succeed");
        assert!(bytes.len() > HEADER_LEN);

        let (decoded, _key, header) =
            decrypt_vault(&bytes, "correct horse battery staple").expect("decrypt should succeed");
        assert_eq!(header.version, VAULT_VERSION);
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_vault_wrong_passphrase_fails() {
        let data = sample_vault();
        let bytes = encrypt_vault(&data, "right-pass", KdfParams::testing()).unwrap();
        let err = decrypt_vault(&bytes, "wrong-pass").unwrap_err();
        assert!(matches!(err, VaultError::InvalidPassphrase));
    }

    #[test]
    fn test_vault_aad_header_tamper_fails() {
        let data = sample_vault();
        let mut bytes = encrypt_vault(&data, "my-pass", KdfParams::testing()).unwrap();

        // Tamper with salt byte inside authenticated header
        bytes[20] ^= 0x01;
        let err = decrypt_vault(&bytes, "my-pass").unwrap_err();
        assert!(matches!(err, VaultError::InvalidPassphrase));
    }

    #[test]
    fn test_vault_unique_nonce_per_save() {
        let data = sample_vault();
        let salt = random_salt();
        let kdf = KdfParams::testing();
        let key = derive_key("same-pass", &salt, kdf).unwrap();

        let save1 = encrypt_vault_with_key(&data, &key, salt, kdf).unwrap();
        let save2 = encrypt_vault_with_key(&data, &key, salt, kdf).unwrap();

        assert_ne!(
            &save1[35..59],
            &save2[35..59],
            "nonces must be unique per save"
        );
        assert_ne!(&save1[HEADER_LEN..], &save2[HEADER_LEN..]);
    }

    #[test]
    fn test_vault_atomic_save_and_reload() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("prod.ffsvault");
        let data = sample_vault();
        let bytes = encrypt_vault(&data, "pass123", KdfParams::testing()).unwrap();

        save_vault_atomic(&path, &bytes).unwrap();
        let loaded = load_vault_file(&path).unwrap();
        let (decoded, _, _) = decrypt_vault(&loaded, "pass123").unwrap();
        assert_eq!(decoded, data);

        // Ensure no leftover temp files remain
        let count = std::fs::read_dir(tmp.path()).unwrap().count();
        assert_eq!(count, 1);
    }
}
