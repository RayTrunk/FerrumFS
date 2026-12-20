use std::path::{Path, PathBuf};

use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default GitHub repository (`owner/repo`) queried for releases.
/// Override at runtime via the `FERRUMFS_UPDATE_REPO` env var or the Settings UI.
pub const DEFAULT_GITHUB_REPO: &str = "RayTrunk/FerrumFS";

/// Errors returned during update discovery, checksum verification, or binary replacement.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("network error: {0}")]
    Network(String),
    #[error("invalid repository identifier: {0}")]
    InvalidRepo(String),
    #[error("invalid release response: {0}")]
    InvalidResponse(String),
    #[error("no compatible binary asset found for this platform")]
    NoMatchingAsset,
    #[error("SHA-256 checksum mismatch (expected {expected}, got {actual})")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Subset of the GitHub Releases API response.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    pub html_url: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// Information about a newer release available on GitHub.
#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub version: String,
    pub html_url: String,
    pub asset: ReleaseAsset,
    pub checksum_url: Option<String>,
    pub notes: String,
}

/// Result of checking GitHub for a newer release.
#[derive(Debug, Clone)]
pub enum UpdateCheck {
    UpToDate { current: String },
    Available(UpdateInfo),
}

/// Resolve the configured GitHub repository (`owner/repo`).
pub fn default_update_repo() -> String {
    std::env::var("FERRUMFS_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string())
}

/// Parse a SemVer tag like `v1.2.3` or `1.2.3-beta.1` into `(major, minor, patch)`.
pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let cleaned = tag.trim().trim_start_matches(['v', 'V']);
    let core = cleaned.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

/// Return `true` when `candidate_tag` is strictly newer than `current_version`.
pub fn is_newer_version(candidate_tag: &str, current_version: &str) -> bool {
    match (parse_semver(candidate_tag), parse_semver(current_version)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

/// Validate `owner/repo` syntax before building the GitHub API URL.
pub fn validate_repo_slug(repo: &str) -> Result<&str, UpdateError> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(UpdateError::InvalidRepo(trimmed.into()));
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && !s.contains("..")
            && !s.contains('/')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(UpdateError::InvalidRepo(trimmed.into()));
    }
    Ok(trimmed)
}

/// Select the best matching release asset for the current OS.
pub fn select_platform_asset(assets: &[ReleaseAsset]) -> Option<ReleaseAsset> {
    let needle = if cfg!(windows) {
        "ferrumfs.exe"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };

    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(needle))
        .or_else(|| {
            assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                if cfg!(windows) {
                    lower.contains("ferrumfs")
                        && lower.ends_with(".exe")
                        && !lower.contains("server")
                } else {
                    lower.contains("ferrumfs") && lower.contains(needle)
                }
            })
        })
        .cloned()
}

/// Extract the expected lowercase SHA-256 hex digest for `asset_name` from a `SHA256SUMS` file.
pub fn parse_sha256_sum(checksums: &str, asset_name: &str) -> Option<String> {
    for line in checksums.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
            && file.eq_ignore_ascii_case(asset_name)
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn build_client() -> Result<Client, UpdateError> {
    Client::builder()
        .user_agent(format!("FerrumFS/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| UpdateError::Network(e.to_string()))
}

/// Query GitHub Releases for a newer version than `current_version`.
pub async fn check_for_update(
    repo: &str,
    current_version: &str,
) -> Result<UpdateCheck, UpdateError> {
    let slug = validate_repo_slug(repo)?;
    let url = format!("https://api.github.com/repos/{slug}/releases/latest");
    let client = build_client()?;

    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(UpdateError::Network(format!(
            "GitHub API HTTP {}",
            resp.status().as_u16()
        )));
    }

    let raw_json = resp
        .bytes()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    let release: GitHubRelease = serde_json::from_slice(&raw_json)
        .map_err(|e| UpdateError::InvalidResponse(e.to_string()))?;

    if !is_newer_version(&release.tag_name, current_version) {
        return Ok(UpdateCheck::UpToDate {
            current: current_version.to_string(),
        });
    }

    let asset = select_platform_asset(&release.assets).ok_or(UpdateError::NoMatchingAsset)?;
    let checksum_url = release
        .assets
        .iter()
        .find(|a| {
            let l = a.name.to_ascii_lowercase();
            l == "sha256sums" || l == "sha256sums.txt"
        })
        .map(|a| a.browser_download_url.clone());

    Ok(UpdateCheck::Available(UpdateInfo {
        version: release.tag_name.trim_start_matches(['v', 'V']).to_string(),
        html_url: release.html_url,
        asset,
        checksum_url,
        notes: release.body,
    }))
}

/// Download `info.asset`, verify SHA-256 if a `SHA256SUMS` asset is present, and atomically
/// replace the currently running executable (leaving `.old` for cleanup on next launch).
pub async fn download_and_install(info: &UpdateInfo) -> Result<PathBuf, UpdateError> {
    let current_exe = std::env::current_exe()?;
    let parent = current_exe
        .parent()
        .ok_or_else(|| UpdateError::Io(std::io::Error::other("missing exe parent dir")))?;
    let client = build_client()?;

    // Download asset bytes and compute SHA-256 digest
    let resp = client
        .get(&info.asset.browser_download_url)
        .send()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(UpdateError::Network(format!(
            "Download HTTP {}",
            resp.status().as_u16()
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual_sha = hex::encode(hasher.finalize());

    if let Some(ref sum_url) = info.checksum_url {
        let sum_resp = client
            .get(sum_url)
            .send()
            .await
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        if sum_resp.status().is_success() {
            let sum_text = sum_resp
                .text()
                .await
                .map_err(|e| UpdateError::Network(e.to_string()))?;
            if let Some(expected) = parse_sha256_sum(&sum_text, &info.asset.name)
                && actual_sha != expected
            {
                return Err(UpdateError::ChecksumMismatch {
                    expected,
                    actual: actual_sha,
                });
            }
        }
    }

    // Write staged binary into same directory as running executable
    let staged = parent.join(format!("{}.new", info.asset.name));
    std::fs::write(&staged, &bytes)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
    }

    replace_executable(&current_exe, &staged)?;
    Ok(current_exe)
}

fn replace_executable(current_exe: &Path, staged: &Path) -> Result<(), UpdateError> {
    let backup = current_exe.with_extension("exe.old");
    let _ = std::fs::remove_file(&backup);

    // Rename running exe aside (permitted on Windows even while running)
    std::fs::rename(current_exe, &backup)?;
    if let Err(err) = std::fs::rename(staged, current_exe) {
        // Roll back on failure so the user is never left without a binary
        let _ = std::fs::rename(&backup, current_exe);
        return Err(UpdateError::Io(err));
    }
    Ok(())
}

/// Remove any leftover `.exe.old` backup created by a previous self-update.
pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let backup = exe.with_extension("exe.old");
        if backup.exists() {
            let _ = std::fs::remove_file(backup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_compare() {
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("1.0.0-beta.1"), Some((1, 0, 0)));
        assert!(is_newer_version("v1.0.1", "1.0.0"));
        assert!(is_newer_version("v1.2.0", "1.0.9"));
        assert!(!is_newer_version("v1.0.0", "1.0.0"));
        assert!(!is_newer_version("v0.9.9", "1.0.0"));
    }

    #[test]
    fn test_validate_repo_slug() {
        assert!(validate_repo_slug("RTrunk/FerrumFS").is_ok());
        assert!(validate_repo_slug("org-name/repo_1.0").is_ok());
        assert!(validate_repo_slug("invalid").is_err());
        assert!(validate_repo_slug("a/b/c").is_err());
        assert!(validate_repo_slug("../evil").is_err());
    }

    #[test]
    fn test_parse_sha256_sum() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let text = format!("{digest}  ferrumfs.exe\n");
        assert_eq!(
            parse_sha256_sum(&text, "ferrumfs.exe").as_deref(),
            Some(digest)
        );
        assert_eq!(parse_sha256_sum(&text, "other.exe"), None);
    }

    #[test]
    fn test_select_platform_asset() {
        let assets = vec![
            ReleaseAsset {
                name: "ferrumfs-server.exe".into(),
                browser_download_url: "https://example/server".into(),
                size: 10,
            },
            ReleaseAsset {
                name: "ferrumfs.exe".into(),
                browser_download_url: "https://example/client".into(),
                size: 20,
            },
        ];
        if cfg!(windows) {
            let picked = select_platform_asset(&assets).unwrap();
            assert_eq!(picked.name, "ferrumfs.exe");
        }
    }
}
