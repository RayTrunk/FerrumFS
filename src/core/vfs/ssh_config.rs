use crate::core::import::{ImportCandidate, ImportSource};
use crate::core::vault::{AuthMethod, Bookmark};
use crate::core::vfs::Protocol;

/// A resolved host block parsed from `~/.ssh/config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostConfig {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
}

#[derive(Default)]
struct RawBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<String>,
    proxy_jump: Option<String>,
}

/// Parse `~/.ssh/config` content into concrete `SshHostConfig` entries,
/// applying `Host *` wildcard defaults to all concrete host aliases.
pub fn parse_ssh_config(content: &str) -> Vec<SshHostConfig> {
    let mut blocks: Vec<RawBlock> = Vec::new();
    let mut current: Option<RawBlock> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Strip inline comments
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        let (key, val) = match split_directive(line) {
            Some(pair) => pair,
            None => continue,
        };

        if key.eq_ignore_ascii_case("Host") {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            let patterns = val.split_whitespace().map(ToOwned::to_owned).collect();
            current = Some(RawBlock {
                patterns,
                ..RawBlock::default()
            });
        } else if let Some(ref mut blk) = current {
            match key.to_ascii_lowercase().as_str() {
                "hostname" => blk.hostname = Some(val.to_string()),
                "user" => blk.user = Some(val.to_string()),
                "port" => blk.port = val.parse::<u16>().ok(),
                "identityfile" => blk.identity_file = Some(val.trim_matches('"').to_string()),
                "proxyjump" => blk.proxy_jump = Some(val.to_string()),
                _ => {}
            }
        }
    }

    if let Some(prev) = current.take() {
        blocks.push(prev);
    }

    // Collect global defaults from `Host *`
    let mut default_user: Option<String> = None;
    let mut default_port: Option<u16> = None;
    let mut default_identity: Option<String> = None;
    let mut default_proxy: Option<String> = None;

    for blk in &blocks {
        if blk.patterns.iter().any(|p| p == "*") {
            if default_user.is_none() {
                default_user = blk.user.clone();
            }
            if default_port.is_none() {
                default_port = blk.port;
            }
            if default_identity.is_none() {
                default_identity = blk.identity_file.clone();
            }
            if default_proxy.is_none() {
                default_proxy = blk.proxy_jump.clone();
            }
        }
    }

    let mut resolved = Vec::new();
    for blk in blocks {
        for pat in &blk.patterns {
            if pat.contains('*') || pat.contains('?') || pat.starts_with('!') {
                continue;
            }
            resolved.push(SshHostConfig {
                alias: pat.clone(),
                hostname: blk.hostname.clone().unwrap_or_else(|| pat.clone()),
                user: blk.user.clone().or_else(|| default_user.clone()),
                port: blk.port.or(default_port).unwrap_or(22),
                identity_file: blk
                    .identity_file
                    .clone()
                    .or_else(|| default_identity.clone()),
                proxy_jump: blk.proxy_jump.clone().or_else(|| default_proxy.clone()),
            });
        }
    }

    resolved
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = line[..idx].trim();
    let val = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim();
    if key.is_empty() || val.is_empty() {
        None
    } else {
        Some((key, val))
    }
}

/// Convert parsed `~/.ssh/config` hosts into `ImportCandidate`s for the shared vault import pipeline.
pub fn to_import_candidates(hosts: &[SshHostConfig]) -> Vec<ImportCandidate> {
    hosts
        .iter()
        .map(|h| {
            let auth = match &h.identity_file {
                Some(path) => AuthMethod::PrivateKey {
                    key_path: Some(path.clone()),
                    embedded_key_id: None,
                    passphrase: None,
                },
                None => AuthMethod::SshAgent,
            };
            let mut bm = Bookmark::new(
                &h.alias,
                Protocol::Sftp,
                &h.hostname,
                h.user.clone().unwrap_or_default(),
                auth,
            );
            bm.port = h.port;
            bm.folder = vec!["SSH Config".into()];
            ImportCandidate {
                source: ImportSource::SshConfig,
                bookmark: bm,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ssh_config_multi_host_and_wildcards() {
        let cfg = r#"
# Global defaults
Host *
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_ed25519

Host prod-web
    HostName 192.168.10.20
    User admin

Host staging
    HostName staging.example.com
    Port 22
    ProxyJump bastion
"#;

        let hosts = parse_ssh_config(cfg);
        assert_eq!(hosts.len(), 2);

        assert_eq!(hosts[0].alias, "prod-web");
        assert_eq!(hosts[0].hostname, "192.168.10.20");
        assert_eq!(hosts[0].user.as_deref(), Some("admin"));
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(
            hosts[0].identity_file.as_deref(),
            Some("~/.ssh/id_ed25519")
        );

        assert_eq!(hosts[1].alias, "staging");
        assert_eq!(hosts[1].hostname, "staging.example.com");
        assert_eq!(hosts[1].user.as_deref(), Some("deploy"));
        assert_eq!(hosts[1].port, 22);
        assert_eq!(hosts[1].proxy_jump.as_deref(), Some("bastion"));

        let candidates = to_import_candidates(&hosts);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].source, ImportSource::SshConfig);
        assert_eq!(candidates[0].bookmark.folder, vec!["SSH Config"]);
    }
}
