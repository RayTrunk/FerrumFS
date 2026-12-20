# FerrumFS — Phase 1 (Core-First) Design Specification

**Date:** 2026-12-20  
**Project Root:** `E:\gemini\FerrumFS`  
**License:** MIT (Open Source — `LICENSE` file + `license = "MIT"` in `Cargo.toml`)  
**Scope:** Phase 1 — Core Layer (`core/vfs`, `core/vault`, `core/import`, `core/transfer`)  
**Follow-up:** Phase 2 — Iced Dual-Pane GUI (`src/ui/`, Apple HIG Light/Dark, Keymaps, Iconify SVGs, Transfer-Drawer, Conflict-Dialog, OS Terminal Launcher)

---

## 1. Goals & Architectural Strategy

FerrumFS is a fast, portable, single-binary dual-pane file manager in Rust (Edition 2024) targeting Windows, Linux, and macOS with zero Electron/WebView overhead and zero mandatory C/OpenSSL system dependencies.

We build **Core-First** in a single Cargo crate (`ferrumfs`) with `src/lib.rs` exposing `core::*` and a minimal `src/main.rs` bootstrap ready for Phase 2's Iced UI:

```text
E:\gemini\FerrumFS\
├── Cargo.toml
├── LICENSE                     # MIT Open Source License
├── docs/
│   └── superpowers/
│       └── specs/
│           └── 2026-12-20-ferrumfs-core-design.md
├── assets/
│   └── icons/                  # Reserved for Phase 2 static Iconify SVGs
└── src/
    ├── lib.rs                  # Public core exports
    ├── main.rs                 # Minimal Phase-1 binary entry point
    └── core/
        ├── mod.rs
        ├── vfs/
        │   ├── mod.rs          # FileSystem trait, VfsPath, Entry, Capabilities, VfsError
        │   ├── registry.rs     # ConnectionRegistry (tracks active sessions for Vault lock)
        │   ├── local.rs        # Local OS filesystem + drives/mounts
        │   ├── sftp.rs         # SFTP & SCP via russh + russh-sftp
        │   ├── ssh_config.rs   # ~/.ssh/config parser
        │   ├── ftp.rs          # FTP & FTPS (Explicit/Implicit TLS) via suppaftp + rustls
        │   ├── s3.rs           # S3-compatible via reqwest (rustls) + SigV4 + quick-xml
        │   ├── webdav.rs       # WebDAV / WebDAVS via reqwest (rustls) + quick-xml
        │   └── smb.rs          # Feature-gated SMB boundary (#[cfg(feature = "smb")])
        ├── vault/
        │   ├── mod.rs          # Public vault API & error types
        │   ├── crypto.rs       # Argon2id + XChaCha20-Poly1305 + AAD header + atomic save
        │   ├── model.rs        # VaultData, Bookmark, AuthMethod, StoredKey, Zeroizing wrappers
        │   └── session.rs      # VaultSession (Locked/Unlocked), Auto-Lockout watchdog
        ├── import/
        │   ├── mod.rs          # ImportCandidate, ImportWarning, ImportReport
        │   ├── filezilla.rs    # FileZilla sitemanager.xml parser
        │   ├── winscp.rs       # WinSCP.ini parser + obscure password decoder
        │   └── pipeline.rs     # Preview, deduplication, conflict resolution, vault commit
        └── transfer/
            ├── mod.rs          # Public transfer types & events
            ├── conflict.rs     # ConflictRequest, ConflictDecision, rename suggestions
            ├── worker.rs       # Streaming chunk copy/move, pause/resume/cancel, speed/ETA
            └── queue.rs        # TransferQueue, semaphore concurrency, batch policies
```

### Key Non-Functional Constraints
- **Pure Rust & `rustls` everywhere:** No OpenSSL, `libssh2`, or C compiler required on Windows/Linux/macOS.
- **Strict UI decoupling:** All I/O, crypto, and transfers run asynchronously on `tokio` and communicate via typed channels so Phase 2 Iced (`iced::Task` / `Subscription`) plugs in cleanly without blocking the UI thread.
- **No plaintext secrets on disk or in logs:** All passwords, private keys, and tokens use `zeroize::Zeroizing<String>` and redacted `Debug` implementations.

---

## 2. Unified VFS Architecture (`src/core/vfs/`)

### 2.1 Core Types
- **`Protocol`:** `Local`, `Sftp`, `Scp`, `Ftp`, `FtpsExplicit`, `FtpsImplicit`, `S3`, `WebDav`, `WebDavs`, `Smb`.
- **`VfsPath`:** Immutable wrapper around normalized UTF-8 paths.
  - Remote paths use POSIX `/`-separated canonical form (always starting with `/`, no trailing `/` except root).
  - Local paths preserve OS semantics (Windows drive letters `C:\...` and UNC paths; Unix `/...`) and expose helpers `join(&str)`, `parent() -> Option<VfsPath>`, `file_name() -> Option<&str>`, `as_str() -> &str`.
- **`Entry` & `EntryKind`:**
  - `EntryKind`: `File`, `Dir`, `Symlink { target: Option<String> }`.
  - `Entry`: `{ name: String, path: VfsPath, kind: EntryKind, size: u64, modified: Option<SystemTime>, permissions: Option<u32>, is_hidden: bool }`.
- **`Capabilities`:** `{ supports_resume: bool, supports_server_side_move: bool, supports_permissions: bool, supports_symlinks: bool }`.
- **`VfsError` (`thiserror`):**
  - `NotFound(String)`, `PermissionDenied(String)`, `AlreadyExists(String)`, `AuthFailed(String)`, `ConnectionLost(String)`, `Timeout(String)`, `InvalidPath(String)`, `Unsupported(String)`, `Io(#[from] std::io::Error)`, `Protocol(String)`.
  - Helper `is_transient(&self) -> bool` returns `true` for `ConnectionLost` and `Timeout` (used by Transfer retry logic).

### 2.2 `FileSystem` Trait
```rust
pub type BoxAsyncRead = Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>;
pub type BoxAsyncWrite = Pin<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>;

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
    async fn open_write(&self, path: &VfsPath, total_size: Option<u64>, offset: u64) -> Result<BoxAsyncWrite, VfsError>;
    async fn disconnect(&self) -> Result<(), VfsError>;
}
```
- `open_read` / `open_write` with `offset` enable unified streaming for Local <-> Remote and Remote <-> Remote transfers without local temporary files, plus resume support when `capabilities().supports_resume` is true.

### 2.3 Protocol Implementations
1. **`local.rs` (`LocalFs`):**
   - Uses `tokio::fs`.
   - `roots()`: On Windows probes existing drive letters `A:\`..`Z:\`; on Unix returns `/` plus existing mount directories (`/mnt`, `/media`, `/Volumes`).
   - Full support for `resume`, `server_side_move`, recursive `remove`, `offset` seek on read/write.
2. **`sftp.rs` & `ssh_config.rs` (`SftpFs`):**
   - Built on `russh`, `russh-sftp`, and `russh-keys` (Pure Rust).
   - Supports password auth, private key (with optional passphrase in `Zeroizing<String>`), and SSH agent forwarding/auth.
   - Host key verification via injectable callback (`HostKeyPolicy`: strict/known-hosts or explicit user-approval callback).
   - SCP fallback command support for servers without SFTP subsystem.
   - `ssh_config.rs`: Parses `~/.ssh/config` (`Host`, `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump`) into structured `SshHostConfig` entries usable both for connecting and for bookmark import.
3. **`ftp.rs` (`FtpFs`):**
   - Built on `suppaftp` (async `tokio` + `rustls` TLS connector).
   - Supports plain FTP, Explicit FTPS (`AUTH TLS`), and Implicit FTPS (port 990), PASV/EPSV mode, directory listing parsing, and `REST` offset resume.
4. **`s3.rs` (`S3Fs`):**
   - Built on `reqwest` (`rustls`) + custom AWS Signature Version 4 (`hmac`, `sha2`) + `quick-xml`.
   - Works with AWS S3, Hetzner Object Storage, Cloudflare R2, and MinIO via configurable `endpoint`, `region`, `bucket`, and `force_path_style: bool`.
   - Maps `/` to bucket root (or bucket list if no bucket pinned), prefixes to virtual directories (`ListObjectsV2` with `delimiter=/`), `PUT`/`GET` with `Range` header for read resume, and Multipart Upload for streams exceeding threshold (default 16 MiB).
5. **`webdav.rs` (`WebDavFs`):**
   - Built on `reqwest` (`rustls`) + `quick-xml`.
   - Implements `PROPFIND` (Depth: 1 for `list_dir`, Depth: 0 for `stat`), `MKCOL`, `GET` (with `Range`), `PUT`, `DELETE`, `MOVE`, Basic and Bearer auth.
6. **`smb.rs` (`SmbFs`):**
   - Strictly behind `#[cfg(feature = "smb")]`.
   - Without the feature flag, `connect_smb(...)` returns `Err(VfsError::Unsupported("SMB support not enabled in this build".into()))`.
   - With `--features smb`, provides the isolated SMB adapter boundary implementing `FileSystem` so the rest of the codebase stays completely decoupled from SMB internals.

### 2.4 `ConnectionRegistry` (`registry.rs`)
- Thread-safe registry (`Arc<RwLock<HashMap<SessionId, Arc<dyn FileSystem>>>>`) holding all active remote `FileSystem` sessions.
- Exposes `register`, `get`, `remove`, and `disconnect_all() -> Vec<(SessionId, Result<(), VfsError>)>`.
- Wired directly into `VaultSession::lock()` so locking the vault cleanly disconnects every active remote connection.

---

## 3. Encrypted Vault & Security Audit (`src/core/vault/`)

### 3.1 Threat Model & Design Justifications

| Threat | Mitigation | Justification |
|---|---|---|
| **Offline brute-force** against a stolen `.ffsvault` file | **Argon2id (v0x13)** with `m_cost = 65_536` KiB (64 MiB), `t_cost = 3`, `p_cost = 4`, 32-byte key output, and 16-byte random salt from `OsRng`. | Memory-hard OWASP-recommended parameters make GPU/ASIC cracking expensive while keeping interactive unlock ~200–400 ms on desktop CPUs. Storing KDF parameters in the header allows future strengthening without breaking old vaults. |
| **Nonce reuse** (breaks AEAD confidentiality & authenticity) | **XChaCha20-Poly1305** with a fresh 24-byte (192-bit) random nonce from `OsRng` on every single save. | 192-bit random nonces make collision probability negligible even across billions of saves, eliminating the 96-bit birthday-bound risk of standard ChaCha20-Poly1305 or AES-256-GCM without needing a persistent counter. |
| **Header tampering / KDF downgrade attack** | The entire unencrypted 59-byte file header is passed as **AAD** (Associated Authenticated Data) to XChaCha20-Poly1305. | Any bit-flip in magic, version, KDF parameters, salt, or nonce causes AEAD authentication to fail immediately before plaintext is returned. |
| **Memory dump / secret leakage in RAM or logs** | Master key (`Zeroizing<[u8; 32]>`) and all secret strings (`Zeroizing<String>`) implement `Zeroize + ZeroizeOnDrop`. Custom `Debug` prints `[REDACTED]`. | Secrets are overwritten with zeros immediately on lock or drop, minimizing exposure window in process memory and preventing accidental log/panic leaks. |
| **Plaintext temp files / crash corruption / weak permissions** | Encrypt entirely in memory; write ciphertext to a temp file in the **same directory** with mode `0600` (Unix), call `sync_all()`, then atomically rename over the `.ffsvault` path. | Zero plaintext ever touches disk; crashes mid-write leave the previous valid `.ffsvault` intact; same-directory temp guarantees atomic rename on the same filesystem. |

### 3.2 `.ffsvault` Binary Format (v1)
```text
Offset  Size  Field
0       4     Magic: b"FFSV"
4       2     Format version: u16 LE (= 1)
6       1     KDF algorithm ID: u8 (= 1 for Argon2id)
7       4     Argon2 m_cost (KiB): u32 LE (default 65536)
11      4     Argon2 t_cost (iterations): u32 LE (default 3)
15      4     Argon2 p_cost (lanes): u32 LE (default 4)
19      16    Random Salt (16 bytes)
35      24    Random XChaCha20-Poly1305 Nonce (24 bytes)
--- Total Header: 59 bytes (authenticated as AEAD AAD) ---
59      N     Ciphertext + 16-byte Poly1305 Tag (encrypted UTF-8 JSON of VaultData)
```
*(Note: No compression is applied before encryption to avoid compression side-channels and keep the format minimal and deterministic.)*

### 3.3 Vault Data Model (`model.rs`)
- `VaultData`:
  - `schema_version: u32` (`1`)
  - `bookmarks: Vec<Bookmark>`
  - `ssh_keys: Vec<StoredSshKey>`
  - `settings: VaultSettings { auto_lock_minutes: Option<u32> }` (presets: `Some(5)`, `Some(15)`, `Some(30)`, `None`)
- `Bookmark`:
  - `id: Uuid`, `name: String`, `folder: Vec<String>`, `protocol: Protocol`, `host: String`, `port: u16`, `username: String`, `initial_path: Option<String>`, `auth: AuthMethod`, `extra: ProtocolExtras` (e.g., S3 region/bucket/path_style, FTPS TLS mode, WebDAV base path).
- `AuthMethod`:
  - `Anonymous`
  - `Prompt`
  - `Password(SecretString)` (`SecretString` wraps `Zeroizing<String>` with redacted `Debug`)
  - `PrivateKey { key_path: Option<String>, embedded_key_id: Option<Uuid>, passphrase: Option<SecretString> }`
  - `SshAgent`
  - `S3Credentials { access_key_id: String, secret_access_key: SecretString, session_token: Option<SecretString> }`

### 3.4 Auto-Lockout & Lifecycle (`session.rs`)
- `VaultSession` holds `Arc<RwLock<VaultState>>` (`Locked` | `Unlocked { key, data, last_activity, path }`) and a reference to `ConnectionRegistry`.
- `touch()` updates `last_activity = Instant::now()`.
- `lock(reason: LockReason)` transitions state to `Locked` (dropping `key` and `data`, which triggers `ZeroizeOnDrop`), calls `registry.disconnect_all().await`, and broadcasts `VaultEvent::Locked(reason)`.
- `spawn_lock_watchdog(session, check_interval)` runs a lightweight `tokio` task that triggers `lock(LockReason::Inactivity)` once `last_activity.elapsed() >= timeout`.

---

## 4. Bookmark Importers (`src/core/import/`)

All importers output a uniform `ImportReport { candidates: Vec<ImportCandidate>, warnings: Vec<ImportWarning> }` and feed into the shared preview & deduplication pipeline.

### 4.1 FileZilla Importer (`filezilla.rs`)
- Parses `sitemanager.xml` with `quick-xml`.
- Preserves nested `<Folder>` hierarchy as `folder: Vec<String>`.
- Maps `<Protocol>` IDs (`0` -> FTP, `1` -> SFTP, `3` -> FTPS Implicit, `4` -> FTPS Explicit, `6` -> S3/WebDAV depending on host/type) and `<Logontype>` (`0` Anonymous, `1` Normal, `2`/`3` Prompt, `5` KeyFile).
- Password handling:
  - `<Pass encoding="base64">` -> decoded directly into `SecretString` (`Zeroizing<String>`).
  - `<Pass encoding="plain">` (legacy) -> stored in `SecretString`.
  - `<Pass encoding="crypt">` (FileZilla master password) -> **never imported as garbage**; sets `AuthMethod::Prompt` and records `ImportWarning::MasterPasswordProtected { bookmark_name }`.

### 4.2 WinSCP Importer (`winscp.rs`)
- Parses `WinSCP.ini` (`[Sessions\...]`).
- URL-decodes session section names (`%20`, `%2F`) into folder hierarchy + bookmark name.
- Maps `HostName`, `PortNumber`, `UserName`, `FSProtocol` (`0` SFTP, `1` SCP, `5` FTP, `6` WebDAV, `7` S3), `Ftps`, `PublicKeyFile`, `RemoteDirectory`.
- **WinSCP Obscure Password Decoder:**
  - Implements the standard WinSCP obscure algorithm (`PW_MAGIC = 0xA3`, nibbles decoded from hex string, flag byte `0xFF` handling with 2-byte length + salt skip, XOR decryption, prefix validation/stripping of `username + hostname`) directly into `SecretString`.
  - Malformed or non-matching encrypted strings produce `ImportWarning::PasswordDecodeFailed { bookmark_name }` and fall back to `AuthMethod::Prompt`.

### 4.3 Preview & Deduplication Pipeline (`pipeline.rs`)
- Canonical deduplication key: `(protocol, host.to_ascii_lowercase(), port, username)`.
- `plan_import(existing: &[Bookmark], candidates: Vec<ImportCandidate>) -> ImportPlan`:
  - `New`: no matching key in vault (default action: `Import`).
  - `DuplicateExact`: matching key and identical fields (default action: `Skip`).
  - `Conflict { existing_id, candidate }`: matching key with differing name/path/auth (default action: `KeepExisting`, selectable: `OverwriteExisting` or `KeepBoth`).
- `commit_import(vault_data: &mut VaultData, plan: ImportPlan) -> ImportSummary` applies chosen actions cleanly before the caller saves the vault.

---

## 5. Transfer Queue & Conflict Engine (`src/core/transfer/`)

### 5.1 Transfer Queue (`queue.rs` & `worker.rs`)
- **`TransferQueue`:** Owned handle exposing async methods: `enqueue_copy`, `enqueue_move`, `pause(id)`, `resume(id)`, `retry(id)`, `cancel(id)`, `subscribe_events() -> broadcast::Receiver<TransferEvent>`, `subscribe_conflicts() -> mpsc::Receiver<ConflictPrompt>`.
- **Concurrency:** Bounded by `tokio::sync::Semaphore` (default `max_concurrent = 3`).
- **Streaming & Control:**
  - Copies in 64 KiB chunks from `source.open_read(offset)` to `dest.open_write(total_size, offset)`.
  - Each job owns a `watch::Sender<JobControl>` (`Running` | `Paused` | `Cancelled`) checked on every chunk iteration for immediate pause/cancel responsiveness.
  - On `Resume`, if `dest.capabilities().supports_resume` is true, restarts from `transferred_bytes`; otherwise restarts from offset `0`.
  - **Move semantics:** If source and destination share the same `SessionId` and `capabilities().supports_server_side_move` is true, performs `rename()`. Otherwise performs copy and removes source only after verified completion.
  - **Recursive directories:** Expanding a directory enqueues child entries preserving relative structure (`mkdir` on destination first).
  - **Retry:** Transient errors (`VfsError::is_transient()`) auto-retry up to configurable `max_retries` (default 3) with exponential backoff (500 ms, 1 s, 2 s); manual `retry(id)` works on any `Failed` job.
  - **Progress & ETA:** 5-second sliding window calculates `bytes_per_sec` and `eta_seconds`; progress events are throttled to at most 10 Hz per job to keep Phase 2 UI rendering smooth.

### 5.2 Conflict Engine (`conflict.rs`)
- Before writing a file, the worker checks `dest.stat(&dest_path)`.
- If the destination exists:
  1. Checks batch-level `apply_to_all` policy if already set.
  2. Otherwise sets job status to `WaitingConflict` and sends `ConflictPrompt { transfer_id, source: Entry, destination: Entry, suggested_rename: String, respond: oneshot::Sender<ConflictDecision> }`.
- **`ConflictAction`:**
  - `Overwrite`
  - `Skip`
  - `Rename(String)` (default suggestion: `stem (1).ext`, incrementing until non-existent)
  - `KeepNewer` (compares `source.modified` vs `dest.modified`; if timestamps are unavailable, safely skips)
- Each `ConflictDecision` carries `apply_to_all: bool` scoped to the current transfer batch.

---

## 6. Testing & Verification Strategy (Phase 1)

1. **Vault Tests (`core/vault`):**
   - Create -> save -> reload -> unlock roundtrip with Argon2id + XChaCha20-Poly1305.
   - Wrong password fails with `VaultError::InvalidPassphrase`.
   - Bit-flip in header (KDF param / salt / version) fails AEAD verification (AAD tamper test).
   - Two consecutive saves of identical data produce distinct 24-byte nonces and distinct ciphertexts.
   - `Debug` output of `Bookmark`, `AuthMethod`, `SecretString` never contains raw secret strings.
   - Auto-lockout timer triggers `Locked(LockReason::Inactivity)` and invokes `disconnect()` on registered mock `FileSystem` sessions.
2. **Importer Tests (`core/import`):**
   - FileZilla XML: nested folders, protocols, base64 password decoding, `<Pass encoding="crypt">` warning without crashing.
   - WinSCP INI: URL-decoded session names, obscure password decoding verified against known test vectors, malformed password graceful warning.
   - Deduplication pipeline: `New`, `DuplicateExact`, `Conflict` (`KeepExisting` / `OverwriteExisting` / `KeepBoth`).
3. **VFS Tests (`core/vfs`):**
   - `LocalFs`: `roots`, `mkdir`, `list_dir`, `stat`, `rename`, `remove` (file & recursive dir), offset read/write.
   - `ssh_config.rs`: multi-host config, wildcards, `IdentityFile`, `Port`, `User`.
   - `s3.rs`: AWS SigV4 canonical request & signature unit tests + full `list_dir`/`stat`/`open_read`/`open_write`/`remove` against an in-process mock HTTP server (`tokio::net::TcpListener`).
   - `webdav.rs`: `PROPFIND`/`MKCOL`/`GET`/`PUT`/`DELETE`/`MOVE` against an in-process mock HTTP server.
   - `ftp.rs` & `sftp.rs`: protocol config, path normalization, error mapping, and mock/unit tests.
   - `smb.rs`: default build returns `VfsError::Unsupported`; `cargo check --features smb` compiles cleanly.
4. **Transfer Tests (`core/transfer`):**
   - File and recursive directory copy & move between two `LocalFs` roots and in-memory mock `FileSystem`s.
   - Pause mid-stream + resume verification (byte-exact output).
   - Cancel mid-stream leaves job in `Cancelled`.
   - Transient error injection triggers automatic retry and succeeds.
   - All 4 conflict actions (`Overwrite`, `Skip`, `Rename`, `KeepNewer`) + `apply_to_all`.
5. **Verification Gate:**
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo test`
   - `cargo check --features smb`
