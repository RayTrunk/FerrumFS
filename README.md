<p align="center">
  <img src="assets/ferrumfs-256.png" width="128" alt="FerrumFS Logo" />
</p>

<h1 align="center">FerrumFS</h1>

<p align="center">
  <strong>Fast, cross-platform, native dual-pane file manager in Pure Rust</strong><br />
  A clean, portable alternative to WinSCP &amp; FileZilla — no Electron, no WebView, no OpenSSL.
</p>

<p align="center">
  <a href="https://github.com/RayTrunk/FerrumFS/releases/latest"><img alt="Release" src="https://img.shields.io/badge/release-v1.0.2-3B6E9C.svg" /></a>
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg" />
  <img alt="Rust 2024" src="https://img.shields.io/badge/rust-2024-orange.svg" />
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" />
</p>

---

## Screenshots

<p align="center">
  <img src="assets/screenshots/ferrumfs-main.png" alt="FerrumFS Dual-Pane File Manager (Light Mode)" width="100%" />
</p>

---

## Features

- **Unified Dual-Pane VFS (Pure Rust + `rustls`):**
  - **Local** (Windows drives & Unix mounts)
  - **SFTP & SCP** (`russh`, `russh-sftp`, TOFU `known_hosts` verification, `~/.ssh/config` parser)
  - **FTP & FTPS** (Explicit & Implicit TLS via `suppaftp`)
  - **S3-compatible** (AWS S3, Hetzner Object Storage, Cloudflare R2, MinIO — AWS SigV4)
  - **WebDAV / WebDAVS** (`PROPFIND`, `MKCOL`, `GET`, `PUT`, `MOVE`, `DELETE`)
  - **SMB** (optional behind `--features smb`)
- **Encrypted Vault (`.ffsvault`):**
  - **Argon2id** (`m=64 MiB`, `t=3`, `p=4`) + **XChaCha20-Poly1305** (192-bit random nonce per save, full 59-byte header authenticated as AAD)
  - All secrets kept in `zeroize::Zeroizing<String>` with redacted `Debug` output
  - Configurable auto-lock watchdog (5 / 15 / 30 min + instant manual lock) that zeroizes RAM secrets and disconnects all open remote sessions
- **Migration Assistant (Bookmark Importers):**
  - **FileZilla** (`sitemanager.xml`, Base64 password decoding, warning on master-password encryption)
  - **WinSCP** (`WinSCP.ini`, WinSCP obscure password decoder, URL-decoded folder hierarchies)
  - Preview & deduplication pipeline before committing to the vault
- **Transfer Queue & Conflict Handling:**
  - Collapsible bottom **Transfer Drawer** (progress, throughput, ETA, Pause/Resume, Retry, Cancel)
  - Interactive conflict dialog: *Overwrite / Skip / Rename / Keep Newer / Apply to all*
- **Apple-HIG UI (Iced):**
  - Light & Dark Mode (Auto / Light / Dark) with restrained **Ferrum-Blue** accent
  - Statically embedded monochrome SVG icons (zero runtime downloads)
  - Runtime-switchable keymap profiles: **Commander** (`Tab`, `F5`–`F8`, `Del`) vs. **Desktop/HIG** (`Cmd/Ctrl+C/V/K`)
  - Built-in **Settings** & **Info** dialogs with **GitHub Auto-Updater** (SemVer check, SHA-256 verification, atomic self-replace with rollback)
- **FerrumTerm (`ferrumterm.exe`):**
  - GPU-accelerated companion terminal (based on FAROTERM / Alacritty) bundled alongside `ferrumfs.exe` for instant local or remote SSH terminal launch
- **FerrumFS FTP/FTPS Server (`ferrumfs-server.exe`):**
  - Standalone Pure-Rust daemon built on `libunftp` + `cap-std` per-user root jail
  - Pre-configurable via `ferrumfs-server.toml` (Argon2id password hashes, read-only users, passive port range, optional FTPS TLS)

## Release Bundle

Download the latest release from [**GitHub Releases**](https://github.com/RayTrunk/FerrumFS/releases/latest):

| File | Description |
| --- | --- |
| `ferrumfs.exe` | Dual-Pane File Manager client (with embedded updater & icon) |
| `ferrumterm.exe` | GPU-accelerated companion terminal (picked up automatically in the same folder) |
| `ferrumfs-server.exe` | Standalone Pure-Rust FTP/FTPS server daemon |
| `ferrumfs-server.example.toml` | Documented server configuration template |
| `SHA256SUMS.txt` | SHA-256 checksums for manual & automatic verification |

## FTP/FTPS Server Quick Start

```powershell
.\ferrumfs-server.exe --init-config
.\ferrumfs-server.exe --hash-password
# Paste the generated Argon2id hash into ferrumfs-server.toml, then:
.\ferrumfs-server.exe --config ferrumfs-server.toml --check-config
.\ferrumfs-server.exe --config ferrumfs-server.toml
```

## Build from Source

```powershell
cargo test
cargo build --release
```

## Security

- **Vault:** Argon2id + XChaCha20-Poly1305, atomic temp-file writes (`0600` on Unix), RAM zeroization on lock.
- **SFTP:** TOFU `known_hosts` verification (`~/.ssh/ferrumfs_known_hosts`) with strict mismatch rejection.
- **Server:** Argon2id password hashes only (plaintext rejected), constant-time dummy hash verification on unknown users, `cap-std` root-jail per user.
- **Updates:** Optional manual check against GitHub Releases with SHA-256 checksum verification before replacing the binary.

## License

**FerrumFS V.1.0.2** © 2026 **R.Trunk** — released under the [MIT License](LICENSE).
