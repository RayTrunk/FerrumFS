# FerrumFS Phase 1 (Core-First) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify the complete, pure-Rust core layer of FerrumFS (`core/vfs`, `core/vault`, `core/import`, `core/transfer`) as a single-crate Rust 2024 project in `E:\gemini\FerrumFS` with MIT license, ready for Phase 2's Iced dual-pane GUI.

**Architecture:** Single Cargo crate (`ferrumfs`) with `src/lib.rs` exporting `core::*` and a minimal `src/main.rs`. All I/O, crypto, protocol clients, and transfers run asynchronously on `tokio` and expose clean, channel-driven APIs strictly decoupled from UI. Every protocol implements the unified `FileSystem` trait and registers active sessions in `ConnectionRegistry` so `VaultSession::lock()` zeroizes RAM secrets and disconnects all remote sessions.

**Tech Stack:** Rust 2024 (`rustc 1.99.1`), `tokio`, `async-trait`, `thiserror`, `serde`, `serde_json`, `uuid`, `argon2`, `chacha20poly1305`, `zeroize`, `rand`, `base64`, `quick-xml`, `reqwest` (`rustls`), `hmac`, `sha2`, `hex`, `russh`, `russh-sftp`, `russh-keys`, `suppaftp` (`async-rustls`), `tempfile`.

**Spec:** `docs/superpowers/specs/2026-12-20-ferrumfs-core-design.md`

## Global Constraints

- Project root: `E:\gemini\FerrumFS`
- License: MIT (`LICENSE` file + `license = "MIT"` in `Cargo.toml`)
- Rust Edition: `2024`
- Pure Rust & `rustls` everywhere: zero OpenSSL, `libssh2`, or mandatory C compiler dependencies
- SMB strictly behind `#[cfg(feature = "smb")]`
- All secret values (`password`, `passphrase`, `secret_access_key`, `session_token`, master key) wrapped in `zeroize::Zeroizing<...>` with redacted `Debug` output (`[REDACTED]`)
- Verification gate on every task: `cargo test` green; final gate: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo check --features smb`

---

### Task 1: Project Scaffold, MIT License, Unified VFS Core Types & ConnectionRegistry

**Files:**
- Create: `Cargo.toml`
- Create: `LICENSE`
- Create: `.gitignore`
- Create: `src/lib.rs`
- Create: `src/main.rs`
- Create: `src/core/mod.rs`
- Create: `src/core/vfs/mod.rs`
- Create: `src/core/vfs/registry.rs`

**Interfaces:**
- Produces:
  - `core::vfs::{Protocol, VfsPath, Entry, EntryKind, Capabilities, VfsError, BoxAsyncRead, BoxAsyncWrite, FileSystem}`
  - `core::vfs::registry::{SessionId, ConnectionRegistry}` with `register(Arc<dyn FileSystem>) -> SessionId`, `get(SessionId) -> Option<Arc<dyn FileSystem>>`, `remove(SessionId) -> Option<Arc<dyn FileSystem>>`, `active_count() -> usize`, `disconnect_all() -> Vec<(SessionId, Result<(), VfsError>)>`

- [ ] **Step 1: Create `LICENSE`, `.gitignore`, and `Cargo.toml`**

Create MIT `LICENSE` (2026 FerrumFS Contributors), `.gitignore` (`/target`, `*.ffsvault`, `.DS_Store`), and `Cargo.toml` with `edition = "2024"`, `license = "MIT"`, `[features] smb = []`, and core dependencies (`tokio`, `async-trait`, `thiserror`, `serde`, `serde_json`, `uuid`, `argon2`, `chacha20poly1305`, `zeroize`, `rand`, `base64`, `quick-xml`, `reqwest` with `rustls-tls` and `default-features = false`, `hmac`, `sha2`, `hex`, `chrono`, `bytes`, `futures-util`, `percent-encoding`, `tempfile`, plus `russh`, `russh-sftp`, `russh-keys`, `suppaftp`). Verify dependency resolution via `cargo check`.

- [ ] **Step 2: Write failing unit tests for `VfsPath` and `ConnectionRegistry`**

In `src/core/vfs/mod.rs` (`#[cfg(test)] mod tests`) and `src/core/vfs/registry.rs` (`#[cfg(test)] mod tests`):
- `test_remote_path_normalization`: `"//a/b//c/"` -> `"/a/b/c"`, `join("file.txt")` -> `"/a/b/c/file.txt"`, `parent()` -> `Some("/a/b/c")`, root `"/"` parent -> `None`.
- `test_local_path_join_and_parent`: Windows/Unix local path semantics preserved without corrupting drive prefixes (`C:\Users`).
- `test_registry_disconnect_all`: Registers two mock `FileSystem` instances with `AtomicBool` disconnect flags, calls `disconnect_all().await`, asserts both flags are `true` and `active_count() == 0`.

- [ ] **Step 3: Run tests to verify compilation/failure before implementation**

Run: `cargo test core::vfs`
Expected: FAIL until types and registry methods are implemented.

- [ ] **Step 4: Implement `src/lib.rs`, `src/main.rs`, `src/core/mod.rs`, `src/core/vfs/mod.rs`, `src/core/vfs/registry.rs`**

Implement all VFS types (`Protocol`, `VfsPath`, `Entry`, `EntryKind`, `Capabilities`, `VfsError` with `is_transient()`, `FileSystem` trait) and `ConnectionRegistry`.

- [ ] **Step 5: Run tests and clippy**

Run: `cargo test core::vfs` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS, zero warnings.

- [ ] **Step 6: Commit**

```powershell
git add Cargo.toml Cargo.lock LICENSE .gitignore src/lib.rs src/main.rs src/core/mod.rs src/core/vfs/mod.rs src/core/vfs/registry.rs
git commit -m "feat(vfs): scaffold ferrumfs crate with MIT license, FileSystem trait and ConnectionRegistry"
```

---

### Task 2: Local Filesystem Backend (`core/vfs/local.rs`)

**Files:**
- Create: `src/core/vfs/local.rs`
- Modify: `src/core/vfs/mod.rs` (export `pub mod local;` and `pub use local::LocalFs;`)

**Interfaces:**
- Consumes: `core::vfs::{FileSystem, VfsPath, Entry, EntryKind, Capabilities, VfsError, Protocol, BoxAsyncRead, BoxAsyncWrite}`
- Produces: `core::vfs::LocalFs` implementing `FileSystem`

- [ ] **Step 1: Write failing tests in `src/core/vfs/local.rs`**

Tests using `tempfile::TempDir`:
- `test_local_roots_non_empty`: `LocalFs::new().roots().await` returns at least one valid root (`C:\` on Windows or `/` on Unix).
- `test_local_crud_and_recursive_remove`: `mkdir`, `open_write` (write bytes), `stat` (size matches), `list_dir` (finds entry), `rename`, nested `mkdir` + file + `remove(..., true)` succeeds while `remove(..., false)` on non-empty dir fails.
- `test_local_offset_read_and_write`: writes `"hello world"`, reads from offset 6 -> `"world"`; opens write at offset 6 with `"rust!"` -> file becomes `"hello rust!"`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test core::vfs::local`
Expected: FAIL (`LocalFs` not implemented).

- [ ] **Step 3: Implement `LocalFs`**

Implement `LocalFs` using `tokio::fs` + `tokio::io::AsyncSeekExt`:
- `roots()`: Windows iterates `b'A'..=b'Z'` checking `Path::new(&format!("{drive}:\\")).exists()`; Unix returns `/` plus existing `/mnt`, `/media`, `/Volumes`.
- `open_read(path, offset)`: opens file, seeks to `SeekFrom::Start(offset)` if `offset > 0`, returns `Box::pin(file)`.
- `open_write(path, _total_size, offset)`: if `offset == 0`, creates/truncates; if `offset > 0`, opens read/write without truncating and seeks to `SeekFrom::Start(offset)`.
- `remove(path, recursive)`: checks metadata (`is_dir()` -> `remove_dir_all` if `recursive` else `remove_dir`, file/symlink -> `remove_file`).

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test core::vfs::local` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/core/vfs/local.rs src/core/vfs/mod.rs
git commit -m "feat(vfs): implement LocalFs with drives/mounts, CRUD and offset streaming"
```

---

### Task 3: Encrypted Vault Crypto, Model & Auto-Lockout Session (`core/vault/`)

**Files:**
- Create: `src/core/vault/mod.rs`
- Create: `src/core/vault/model.rs`
- Create: `src/core/vault/crypto.rs`
- Create: `src/core/vault/session.rs`
- Modify: `src/core/mod.rs` (export `pub mod vault;`)

**Interfaces:**
- Consumes: `core::vfs::{Protocol, ConnectionRegistry}`
- Produces:
  - `core::vault::{VaultError, VaultEvent, LockReason}`
  - `core::vault::model::{SecretString, VaultData, Bookmark, AuthMethod, StoredSshKey, VaultSettings, ProtocolExtras}`
  - `core::vault::crypto::{KdfParams, encrypt_vault, decrypt_vault, save_vault_atomic, load_vault_file}`
  - `core::vault::session::{VaultSession, spawn_lock_watchdog}`

- [ ] **Step 1: Write failing tests for model redaction, crypto security properties, and auto-lock session**

Tests:
- `test_secret_string_debug_redacted`: `format!("{:?}", bookmark)` does NOT contain raw password and DOES contain `[REDACTED]`.
- `test_vault_encrypt_decrypt_roundtrip`: create `VaultData` with bookmarks & secrets, encrypt with passphrase, decrypt -> identical data.
- `test_vault_wrong_passphrase_fails`: decrypt with wrong passphrase returns `Err(VaultError::InvalidPassphrase)`.
- `test_vault_aad_header_tamper_fails`: flip 1 bit in header bytes (e.g. `m_cost` byte 7 and magic/salt byte 20) -> decrypt returns `Err(VaultError::InvalidPassphrase)` or `Err(VaultError::CorruptedHeader)`.
- `test_vault_unique_nonce_per_save`: encrypting identical `VaultData` twice with same key yields different 24-byte nonces (bytes `35..59`) and different ciphertexts.
- `test_vault_atomic_save_and_reload`: `save_vault_atomic` writes `.ffsvault` via same-dir temp file; reloading succeeds and leaves no stray `.tmp` files.
- `test_vault_auto_lock_disconnects_sessions`: unlock `VaultSession` with 50 ms test timeout, register mock `FileSystem` in `ConnectionRegistry`, wait for watchdog -> session becomes `Locked`, mock `FileSystem` `disconnected == true`, `VaultEvent::Locked(LockReason::Inactivity)` received.

*(Note: tests use fast `KdfParams::testing()` (`m=1024, t=1, p=1`) so unit tests finish in milliseconds, plus one dedicated test verifying `KdfParams::default()` matches OWASP `m=65536, t=3, p=4`.)*

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test core::vault`
Expected: FAIL.

- [ ] **Step 3: Implement `model.rs`, `crypto.rs`, `session.rs`, `mod.rs`**

- `model.rs`: `SecretString(Zeroizing<String>)` with custom `Debug` (`"[REDACTED]"`), `Serialize`/`Deserialize` (only used inside encrypted JSON payload), `PartialEq`/`Eq` (constant-time or standard), `VaultData`, `Bookmark`, `AuthMethod`, `StoredSshKey`, `VaultSettings`, `ProtocolExtras`.
- `crypto.rs`: Exact 59-byte header (`b"FFSV"`, `u16 LE = 1`, `u8 = 1`, `m_cost u32 LE`, `t_cost u32 LE`, `p_cost u32 LE`, `salt [u8; 16]`, `nonce [u8; 24]`). Uses `argon2::Argon2` (Algorithm::Argon2id, Version::V0x13) to derive `Zeroizing<[u8; 32]>`. Encrypts UTF-8 JSON with `chacha20poly1305::XChaCha20Poly1305` passing `&header[..59]` as `Payload { msg, aad }`. Atomic write via `tempfile::NamedTempFile::new_in(parent_dir)`, sets `0600` on Unix (`#[cfg(unix)]`), `sync_all()`, `persist(path)`.
- `session.rs`: `VaultSession` holding `Arc<RwLock<VaultState>>`, `Arc<ConnectionRegistry>`, `broadcast::Sender<VaultEvent>`. `unlock`, `create`, `save`, `touch`, `with_data`, `with_data_mut`, `is_unlocked`, `lock(reason)` (drops key & data -> triggers `ZeroizeOnDrop`, calls `registry.disconnect_all().await`, emits `VaultEvent::Locked(reason)`). `spawn_lock_watchdog` returns `tokio::task::JoinHandle<()>`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test core::vault` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/core/vault/ src/core/mod.rs
git commit -m "feat(vault): implement Argon2id + XChaCha20-Poly1305 vault, zeroize model and auto-lock session"
```

---

### Task 4: Bookmark Importers & Deduplication Pipeline (`core/import/`)

**Files:**
- Create: `src/core/import/mod.rs`
- Create: `src/core/import/filezilla.rs`
- Create: `src/core/import/winscp.rs`
- Create: `src/core/import/pipeline.rs`
- Modify: `src/core/mod.rs` (export `pub mod import;`)

**Interfaces:**
- Consumes: `core::vault::model::{Bookmark, AuthMethod, SecretString, VaultData, ProtocolExtras}`, `core::vfs::Protocol`
- Produces:
  - `core::import::{ImportSource, ImportCandidate, ImportWarning, ImportReport}`
  - `core::import::filezilla::parse_filezilla_xml(&str) -> Result<ImportReport, ImportError>`
  - `core::import::winscp::{parse_winscp_ini(&str) -> Result<ImportReport, ImportError>, decode_winscp_password(username: &str, hostname: &str, encrypted: &str) -> Result<SecretString, ImportError>}`
  - `core::import::pipeline::{ImportItemStatus, ConflictResolution, PlannedImportItem, ImportPlan, ImportSummary, plan_import, commit_import}`

- [ ] **Step 1: Write failing tests for FileZilla, WinSCP, and Deduplication Pipeline**

Tests:
- `test_filezilla_folders_base64_and_crypt_warning`: XML with nested `<Folder>Prod</Folder>`, SFTP server with `<Pass encoding="base64">c2VjcmV0MTIz</Pass>` -> decoded `"secret123"`, and FTPS server with `<Pass encoding="crypt">...</Pass>` -> `AuthMethod::Prompt` + `ImportWarning::MasterPasswordProtected`.
- `test_winscp_obscure_decoder_roundtrip_and_known_vector`: verifies `decode_winscp_password` against both a known WinSCP obscure vector and an encoder helper in tests; verifies malformed hex yields `Err` / `ImportWarning::PasswordDecodeFailed`.
- `test_winscp_ini_parsing_url_decoded_folders`: INI with `[Sessions\Work%2FProd%20Server]` (`HostName`, `PortNumber`, `UserName`, `FSProtocol=0`, `Password=...`, `PublicKeyFile=...`) parses folder `["Work"]`, name `"Prod Server"`, protocol `Protocol::Sftp`.
- `test_import_pipeline_dedup_and_commit`: given 1 existing bookmark, plan 3 candidates (1 new, 1 exact duplicate, 1 conflict with different password), verify statuses (`New`, `DuplicateExact`, `Conflict`), test `OverwriteExisting`, `KeepExisting`, and `KeepBoth` on `commit_import`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test core::import`
Expected: FAIL.

- [ ] **Step 3: Implement `filezilla.rs`, `winscp.rs`, `pipeline.rs`, `mod.rs`**

Implement XML parsing (`quick-xml`), WinSCP INI parser + exact `0xA3`/`0xFF` obscure decoder, and canonical `(protocol, host.to_ascii_lowercase(), port, username)` deduplication pipeline.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test core::import` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/core/import/ src/core/mod.rs
git commit -m "feat(import): add FileZilla XML, WinSCP INI importers and deduplication pipeline"
```

---

### Task 5: S3 & WebDAV Pure-Rust VFS Backends (`core/vfs/s3.rs`, `core/vfs/webdav.rs`)

**Files:**
- Create: `src/core/vfs/s3.rs`
- Create: `src/core/vfs/webdav.rs`
- Modify: `src/core/vfs/mod.rs` (export `pub mod s3; pub mod webdav;`)

**Interfaces:**
- Consumes: `core::vfs::{FileSystem, VfsPath, Entry, EntryKind, Capabilities, VfsError, Protocol, BoxAsyncRead, BoxAsyncWrite}`, `core::vault::model::SecretString`
- Produces:
  - `core::vfs::s3::{S3Config, S3Fs, sign_v4_headers}`
  - `core::vfs::webdav::{WebDavConfig, WebDavAuth, WebDavFs}`

- [ ] **Step 1: Write failing tests with in-process mock HTTP servers (`tokio::net::TcpListener`)**

Tests in `s3.rs`:
- `test_sigv4_signing_deterministic`: verifies AWS SigV4 `Authorization` header format (`AWS4-HMAC-SHA256 Credential=.../s3/aws4_request, SignedHeaders=..., Signature=...`) against a fixed timestamp & payload hash.
- `test_s3_list_stat_read_write_remove_against_mock`: spawns local HTTP mock server handling `GET /bucket?list-type=2&delimiter=%2F`, `HEAD /bucket/file.txt`, `GET /bucket/file.txt` (with `Range: bytes=6-`), `PUT /bucket/new.txt`, `DELETE /bucket/new.txt`; asserts all `S3Fs` `FileSystem` operations succeed.

Tests in `webdav.rs`:
- `test_webdav_propfind_mkcol_get_put_move_delete_against_mock`: spawns local HTTP mock server handling `PROPFIND` (returns multistatus XML with 1 dir + 1 file), `MKCOL`, `PUT`, `GET` (with `Range`), `MOVE` (`Destination` header), `DELETE`; asserts all `WebDavFs` `FileSystem` operations succeed.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test core::vfs::s3` and `cargo test core::vfs::webdav`
Expected: FAIL.

- [ ] **Step 3: Implement `s3.rs` and `webdav.rs`**

- `s3.rs`: `reqwest::Client` (rustls), SigV4 request signer (`hmac` + `sha2` + `hex`), `ListObjectsV2` XML parser (`quick-xml`), `HeadObject` for `stat`, `GetObject` with `Range: bytes={offset}-` for `open_read`, streaming `AsyncWrite` buffer/pipe that performs `PutObject` (or S3 Multipart Upload when >= 16 MiB) on `poll_shutdown`, `DeleteObject` (and batch/prefix delete for `recursive = true`), `CopyObject` + `DeleteObject` for `rename`.
- `webdav.rs`: `reqwest::Client` (rustls), Basic/Bearer auth, `PROPFIND` (Depth 0 & 1) multistatus XML parser (`quick-xml` handling namespace prefixes like `D:response` / `d:response` / `response`), `MKCOL`, `GET` with `Range`, streaming `PUT` on `poll_shutdown`, `MOVE`, `DELETE`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test core::vfs::s3` and `cargo test core::vfs::webdav` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/core/vfs/s3.rs src/core/vfs/webdav.rs src/core/vfs/mod.rs
git commit -m "feat(vfs): implement Pure-Rust S3 (SigV4) and WebDAV backends with mock HTTP tests"
```

---

### Task 6: SFTP/SCP, `~/.ssh/config`, FTP/FTPS & Feature-Gated SMB (`core/vfs/ssh_config.rs`, `sftp.rs`, `ftp.rs`, `smb.rs`)

**Files:**
- Create: `src/core/vfs/ssh_config.rs`
- Create: `src/core/vfs/sftp.rs`
- Create: `src/core/vfs/ftp.rs`
- Create: `src/core/vfs/smb.rs`
- Modify: `src/core/vfs/mod.rs` (export `ssh_config`, `sftp`, `ftp`, `smb`)

**Interfaces:**
- Consumes: `core::vfs::{FileSystem, VfsPath, Entry, EntryKind, Capabilities, VfsError, Protocol, BoxAsyncRead, BoxAsyncWrite}`, `core::vault::model::{SecretString, Bookmark}`
- Produces:
  - `core::vfs::ssh_config::{SshHostConfig, parse_ssh_config(&str) -> Vec<SshHostConfig>, to_import_candidates(&[SshHostConfig]) -> Vec<ImportCandidate>}`
  - `core::vfs::sftp::{SftpConfig, SshAuth, HostKeyPolicy, SftpFs}`
  - `core::vfs::ftp::{FtpConfig, FtpTlsMode, FtpFs}`
  - `core::vfs::smb::{SmbConfig, connect_smb}` (feature-gated `#[cfg(feature = "smb")]`)

- [ ] **Step 1: Write failing tests for `ssh_config`, `sftp`, `ftp`, and `smb`**

Tests:
- `test_parse_ssh_config_multi_host_and_wildcards`: parses `Host prod`, `Host staging`, `Host *` with `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump`; verifies resolved host defaults and `to_import_candidates`.
- `test_sftp_config_redacts_secrets_and_normalizes_paths`: verifies `Debug` redaction on `SftpConfig`/`SshAuth` and error mapping helpers.
- `test_ftp_listing_parser_and_tls_modes`: verifies Unix/DOS FTP `LIST` line parsing into `Entry` (file, dir, symlink, size) and `FtpTlsMode::{Plain, Explicit, Implicit}` port defaults (21 / 990).
- `test_smb_disabled_returns_unsupported`: without `smb` feature, `connect_smb(...)` returns `Err(VfsError::Unsupported(_))`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test core::vfs::ssh_config` and `cargo test core::vfs::ftp` and `cargo test core::vfs::smb`
Expected: FAIL.

- [ ] **Step 3: Implement `ssh_config.rs`, `sftp.rs`, `ftp.rs`, `smb.rs`**

- `ssh_config.rs`: Parses `~/.ssh/config` blocks, merges `Host *` defaults, expands `~` in `IdentityFile`, converts entries to `ImportCandidate`s.
- `sftp.rs`: Pure-Rust `russh` + `russh-sftp` + `russh-keys` client with password, keyfile/embedded key (passphrase in `SecretString`), and SSH-agent authentication, configurable `HostKeyPolicy` (`AcceptAnyForTest` / `VerifyCallback`), full `FileSystem` implementation (`list_dir`, `stat`, `mkdir`, `remove` recursive, `rename`, `open_read` with offset, `open_write` with offset, `disconnect`), plus SCP fallback helper.
- `ftp.rs`: Pure-Rust `suppaftp` async `tokio` + `rustls` client supporting Plain FTP, Explicit FTPS (`into_secure`), and Implicit FTPS, `LIST` parsing, `REST` offset resume, `FileSystem` trait implementation.
- `smb.rs`: Clean `SmbConfig` + `connect_smb` behind `#[cfg(feature = "smb")]` returning an `SmbFs` adapter boundary when enabled and `VfsError::Unsupported` when disabled.

- [ ] **Step 4: Run tests, clippy, and `--features smb` check**

Run: `cargo test core::vfs` and `cargo check --features smb` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/core/vfs/ssh_config.rs src/core/vfs/sftp.rs src/core/vfs/ftp.rs src/core/vfs/smb.rs src/core/vfs/mod.rs
git commit -m "feat(vfs): implement SFTP/SCP, ssh_config parser, FTP/FTPS and feature-gated SMB boundary"
```

---

### Task 7: Transfer Queue, Worker & Conflict Engine (`core/transfer/`)

**Files:**
- Create: `src/core/transfer/mod.rs`
- Create: `src/core/transfer/conflict.rs`
- Create: `src/core/transfer/worker.rs`
- Create: `src/core/transfer/queue.rs`
- Modify: `src/core/mod.rs` (export `pub mod transfer;`)

**Interfaces:**
- Consumes: `core::vfs::{FileSystem, VfsPath, Entry, EntryKind, VfsError, SessionId}`
- Produces:
  - `core::transfer::{TransferId, BatchId, TransferKind, TransferStatus, TransferSnapshot, TransferEvent}`
  - `core::transfer::conflict::{ConflictAction, ConflictDecision, ConflictPrompt, suggest_rename}`
  - `core::transfer::queue::{TransferQueue, TransferQueueConfig, TransferEndpoint}`

- [ ] **Step 1: Write failing tests for TransferQueue & ConflictEngine**

Tests:
- `test_suggest_rename_increments`: `"report.pdf"` -> `"report (1).pdf"` -> `"report (2).pdf"`; `"Makefile"` -> `"Makefile (1)"`.
- `test_copy_and_move_file_and_recursive_dir`: copies and moves files & nested directories between two `LocalFs` temp directories, verifying byte-exact content and source deletion on move.
- `test_pause_and_resume_stream`: uses a throttled in-memory mock `FileSystem`, pauses mid-transfer, verifies `TransferStatus::Paused`, resumes, verifies `TransferStatus::Completed` and byte-exact output.
- `test_cancel_transfer`: cancels mid-transfer, verifies `TransferStatus::Cancelled`.
- `test_transient_error_auto_retry`: mock `FileSystem` fails once with `VfsError::ConnectionLost`, then succeeds -> job completes automatically.
- `test_conflict_actions_and_apply_to_all`: tests `Overwrite`, `Skip`, `Rename`, `KeepNewer`, and `apply_to_all: true` across multiple conflicting files in one batch (conflict prompt fires only once for the batch).

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test core::transfer`
Expected: FAIL.

- [ ] **Step 3: Implement `conflict.rs`, `worker.rs`, `queue.rs`, `mod.rs`**

- `conflict.rs`: `ConflictAction`, `ConflictDecision`, `ConflictPrompt` (with `oneshot::Sender<ConflictDecision>`), `suggest_rename(name, existing_names)`.
- `worker.rs`: 64 KiB chunk copy loop checking `watch::Receiver<JobControl>` (`Running` / `Paused` / `Cancelled`) on every chunk, 5-second sliding-window speed & ETA estimator, throttled 10 Hz progress snapshots, conflict check via `dest.stat()`, retry with exponential backoff on `VfsError::is_transient()`.
- `queue.rs`: `TransferQueue` managing `Semaphore(max_concurrent)`, job state map, batch `apply_to_all` policy map, `enqueue_copy`, `enqueue_move`, `pause`, `resume`, `retry`, `cancel`, `snapshot_all`, `subscribe_events`, `take_conflict_receiver`.

- [ ] **Step 4: Run tests and clippy**

Run: `cargo test core::transfer` and `cargo clippy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/core/transfer/ src/core/mod.rs
git commit -m "feat(transfer): implement async TransferQueue, streaming worker, retry and ConflictEngine"
```

---

### Task 8: Full Core Verification Gate & Release Binary Check

**Files:**
- Verify all files in `E:\gemini\FerrumFS`

- [ ] **Step 1: Run formatting check**

Run: `cargo fmt --check`
Expected: PASS (exit code 0).

- [ ] **Step 2: Run strict clippy across all targets and SMB feature**

Run: `cargo clippy --all-targets -- -D warnings` and `cargo clippy --all-targets --features smb -- -D warnings`
Expected: PASS, zero warnings.

- [ ] **Step 3: Run full test suite**

Run: `cargo test` and `cargo test --features smb`
Expected: All tests PASS.

- [ ] **Step 4: Verify portable release single-binary build**

Run: `cargo build --release`
Expected: Clean release binary at `target/release/ferrumfs.exe`.
