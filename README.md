<p align="center">
  <img src="assets/ferrumfs-256.png" width="128" alt="FerrumFS Logo" />
</p>

<h1 align="center">FerrumFS</h1>

<p align="center">
  <strong>Schneller, plattformübergreifender Dual-Pane File Manager in Pure Rust</strong><br />
  Portable Alternative zu WinSCP &amp; FileZilla — ohne Electron, ohne WebView, ohne OpenSSL.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg" />
  <img alt="Rust 2024" src="https://img.shields.io/badge/rust-2024-orange.svg" />
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.0-3B6E9C.svg" />
</p>

---

## Features

- **Unified Dual-Pane VFS (Pure Rust + `rustls`):**
  - Lokal (Windows-Laufwerke & Unix-Mounts)
  - SFTP & SCP (`russh`, `russh-sftp`, TOFU `known_hosts`-Prüfung, `~/.ssh/config`-Parser)
  - FTP & FTPS (Explicit & Implicit TLS via `suppaftp`)
  - S3-kompatibel (AWS S3, Hetzner Object Storage, Cloudflare R2, MinIO — AWS SigV4)
  - WebDAV / WebDAVS (`PROPFIND`, `MKCOL`, `GET`, `PUT`, `MOVE`, `DELETE`)
  - SMB (optional per `--features smb`)
- **Verschlüsselter Vault (`.ffsvault`):**
  - **Argon2id** (`m=64 MiB`, `t=3`, `p=4`) + **XChaCha20-Poly1305** (192-Bit-Nonce, 59-Byte-Header als AAD)
  - Alle Secrets in `zeroize::Zeroizing<String>` mit redaktiertem `Debug`
  - Auto-Lockout-Watchdog (5 / 15 / 30 Min. + sofortiges Sperren) inkl. automatischer Trennung aller offenen Remote-Verbindungen
- **Migrations-Assistent:**
  - **FileZilla** (`sitemanager.xml`, Base64-Passwort-Dekodierung, Warnung bei Master-Passwort)
  - **WinSCP** (`WinSCP.ini`, WinSCP-Obscure-Decoder, URL-dekodierte Ordner)
  - Vorschau & Deduplizierung vor dem Speichern in den Vault
- **Transfer-Queue & Konflikthandling:**
  - Einklappbarer Transfer-Drawer (Fortschritt, Rate, ETA, Pause/Resume, Retry, Cancel)
  - Konflikt-Dialog: *Überschreiben / Überspringen / Umbenennen / Neuere behalten / Auf alle anwenden*
- **Apple-HIG UI (Iced):**
  - Light & Dark Mode (Auto/Light/Dark) mit **Ferrum-Blau**
  - Statisch eingebettete monochrome SVG-Icons (kein Online-Download zur Laufzeit)
  - Umschaltbares Keymap-Profil: **Commander** (`Tab`, `F5`–`F8`, `Del`) vs. **Desktop/HIG** (`Cmd/Ctrl+C/V/K`)
  - Eingebetteter **GitHub-Auto-Updater** (SemVer + SHA-256-Prüfung + atomarer Self-Replace mit Rollback)
- **FerrumTerm (`ferrumterm.exe`):**
  - GPU-beschleunigtes Begleit-Terminal (basiert auf FAROTERM/Alacritty) direkt neben `ferrumfs.exe` gebündelt
- **FerrumFS FTP/FTPS Server (`ferrumfs-server.exe`):**
  - Eigenständiger Pure-Rust-Daemon auf Basis von `libunftp` + `cap-std` Root-Jail
  - Vollständig vorkonfigurierbar über `ferrumfs-server.toml` (Argon2id-Passwort-Hashes, `readonly`-Modus, Passiv-Ports, optionales FTPS)

## Schnellstart FTP/FTPS-Server

```powershell
.\ferrumfs-server.exe --init-config
.\ferrumfs-server.exe --hash-password
# Hash in ferrumfs-server.toml eintragen, dann:
.\ferrumfs-server.exe --config ferrumfs-server.toml --check-config
.\ferrumfs-server.exe --config ferrumfs-server.toml
```

## Build aus dem Quellcode

```powershell
cargo test
cargo build --release
```

## Lizenz

**FerrumFS V.1.0.0** © 2026 **R.Trunk** — veröffentlicht unter der [MIT-Lizenz](LICENSE).
