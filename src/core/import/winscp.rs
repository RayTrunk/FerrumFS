use std::collections::HashMap;

use percent_encoding::percent_decode_str;

use super::{ImportCandidate, ImportError, ImportReport, ImportSource, ImportWarning};
use crate::core::vault::{AuthMethod, Bookmark, ProtocolExtras, SecretString};
use crate::core::vfs::Protocol;

const PW_MAGIC: u8 = 0xA3;
const PW_FLAG: u8 = 0xFF;

/// Decode WinSCP's obscure hex password format directly into `SecretString`.
pub fn decode_winscp_password(
    username: &str,
    hostname: &str,
    encrypted_hex: &str,
) -> Result<SecretString, ImportError> {
    let hex_str = encrypted_hex.trim();
    if hex_str.is_empty() || !hex_str.len().is_multiple_of(2) {
        return Err(ImportError::InvalidWinScpPassword(
            "empty or odd-length hex string".into(),
        ));
    }

    let raw_bytes = hex::decode(hex_str)
        .map_err(|e| ImportError::InvalidWinScpPassword(format!("invalid hex: {e}")))?;

    let mut pos = 0usize;
    let next_byte = |pos: &mut usize| -> Result<u8, ImportError> {
        if *pos >= raw_bytes.len() {
            return Err(ImportError::InvalidWinScpPassword(
                "unexpected end of payload".into(),
            ));
        }
        let b = !(raw_bytes[*pos] ^ PW_MAGIC);
        *pos += 1;
        Ok(b)
    };

    let flag = next_byte(&mut pos)?;
    let length = if flag == PW_FLAG {
        let _dummy = next_byte(&mut pos)?;
        usize::from(next_byte(&mut pos)?)
    } else {
        usize::from(flag)
    };

    let salt_len = usize::from(next_byte(&mut pos)?);
    if pos + salt_len + length > raw_bytes.len() {
        return Err(ImportError::InvalidWinScpPassword(
            "payload truncated before salt/password".into(),
        ));
    }
    pos += salt_len;

    let mut clear_bytes = Vec::with_capacity(length);
    for _ in 0..length {
        clear_bytes.push(next_byte(&mut pos)?);
    }

    let clear = String::from_utf8(clear_bytes)
        .map_err(|e| ImportError::InvalidWinScpPassword(format!("invalid utf-8: {e}")))?;
    let expected_prefix = format!("{username}{hostname}");
    if let Some(password) = clear.strip_prefix(&expected_prefix) {
        Ok(SecretString::new(password))
    } else {
        Err(ImportError::InvalidWinScpPassword(
            "username+hostname prefix mismatch".into(),
        ))
    }
}

/// Parse a `WinSCP.ini` file (`[Sessions\...]`) into `ImportReport`.
pub fn parse_winscp_ini(ini: &str) -> Result<ImportReport, ImportError> {
    let mut report = ImportReport::default();
    let mut current_section: Option<String> = None;
    let mut current_kv: HashMap<String, String> = HashMap::new();

    for raw_line in ini.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(sec) = current_section.take() {
                process_session(&sec, &current_kv, &mut report);
            }
            current_kv.clear();
            current_section = Some(line[1..line.len() - 1].to_string());
        } else if let Some((k, v)) = line.split_once('=') {
            current_kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    if let Some(sec) = current_section.take() {
        process_session(&sec, &current_kv, &mut report);
    }

    Ok(report)
}

fn process_session(
    section: &str,
    kv: &HashMap<String, String>,
    report: &mut ImportReport,
) {
    let Some(encoded_name) = section.strip_prefix("Sessions\\") else {
        return;
    };
    if encoded_name.eq_ignore_ascii_case("Default%20Settings") {
        return;
    }

    let decoded_full = percent_decode_str(encoded_name)
        .decode_utf8_lossy()
        .into_owned();
    let mut parts: Vec<String> = decoded_full
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let name = parts.pop().unwrap_or_else(|| decoded_full.clone());
    let folder = parts;

    let host = kv.get("HostName").cloned().unwrap_or_default();
    if host.is_empty() {
        report.warnings.push(ImportWarning::SkippedMalformedEntry {
            label: name,
            reason: "missing HostName".into(),
        });
        return;
    }

    let user = kv.get("UserName").cloned().unwrap_or_default();
    let fs_proto = kv.get("FSProtocol").map(String::as_str).unwrap_or("0");
    let ftps_flag = kv.get("Ftps").map(String::as_str).unwrap_or("0");

    let protocol = match fs_proto {
        "0" => Protocol::Sftp,
        "1" => Protocol::Scp,
        "5" => match ftps_flag {
            "1" => Protocol::FtpsImplicit,
            "2" | "3" => Protocol::FtpsExplicit,
            _ => Protocol::Ftp,
        },
        "6" => {
            if kv.get("WebDavSecure").map(String::as_str) == Some("1") {
                Protocol::WebDavs
            } else {
                Protocol::WebDav
            }
        }
        "7" => Protocol::S3,
        other => {
            report.warnings.push(ImportWarning::UnsupportedProtocol {
                bookmark_name: name,
                raw: other.to_string(),
            });
            return;
        }
    };

    let port = kv
        .get("PortNumber")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| protocol.default_port());

    let auth = if let Some(key_file) = kv.get("PublicKeyFile").filter(|s| !s.is_empty()) {
        let decoded_key = percent_decode_str(key_file)
            .decode_utf8_lossy()
            .into_owned();
        AuthMethod::PrivateKey {
            key_path: Some(decoded_key),
            embedded_key_id: None,
            passphrase: None,
        }
    } else if let Some(enc_pw) = kv.get("Password").filter(|s| !s.is_empty()) {
        match decode_winscp_password(&user, &host, enc_pw) {
            Ok(secret) => AuthMethod::Password(secret),
            Err(e) => {
                report.warnings.push(ImportWarning::PasswordDecodeFailed {
                    bookmark_name: name.clone(),
                    reason: e.to_string(),
                });
                AuthMethod::Prompt
            }
        }
    } else {
        AuthMethod::Prompt
    };

    let mut bm = Bookmark::new(name, protocol, host, user, auth);
    bm.folder = folder;
    bm.port = port;
    bm.initial_path = kv
        .get("RemoteDirectory")
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned());
    bm.extra = ProtocolExtras::default();

    report.candidates.push(ImportCandidate {
        source: ImportSource::WinScp,
        bookmark: bm,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference WinSCP obscure encoder (deterministic salt for unit test verification).
    fn encode_winscp_obscure(username: &str, hostname: &str, password: &str) -> String {
        let encode_byte = |b: u8| -> u8 { (!b) ^ PW_MAGIC };
        let combined = format!("{username}{hostname}{password}");
        let salt = [0x11u8, 0x22, 0x33];
        let mut out = Vec::new();
        out.push(encode_byte(PW_FLAG));
        out.push(encode_byte(0x00));
        out.push(encode_byte(combined.len() as u8));
        out.push(encode_byte(salt.len() as u8));
        for s in salt {
            out.push(encode_byte(s));
        }
        for b in combined.as_bytes() {
            out.push(encode_byte(*b));
        }
        hex::encode_upper(out)
    }

    #[test]
    fn test_winscp_obscure_decoder_roundtrip_and_errors() {
        let enc = encode_winscp_obscure("alice", "prod.example.com", "My$ecret99!");
        let decoded = decode_winscp_password("alice", "prod.example.com", &enc).unwrap();
        assert_eq!(decoded.expose(), "My$ecret99!");

        // Wrong host must fail prefix validation
        assert!(decode_winscp_password("alice", "wrong.host", &enc).is_err());
        // Malformed hex must fail cleanly
        assert!(decode_winscp_password("alice", "prod.example.com", "ZZZ").is_err());
    }

    #[test]
    fn test_winscp_ini_parsing_url_decoded_folders() {
        let enc = encode_winscp_obscure("root", "10.0.0.5", "hunter2");
        let ini = format!(
            r#"[Sessions\Default%20Settings]
HostName=ignored

[Sessions\Work%2FProd%20Server]
HostName=10.0.0.5
PortNumber=2200
UserName=root
FSProtocol=0
Password={enc}
RemoteDirectory=%2Fsrv%2Fapp

[Sessions\Broken%20Pass]
HostName=ftp.example.com
UserName=bob
FSProtocol=5
Ftps=2
Password=INVALIDHEX
"#
        );

        let report = parse_winscp_ini(&ini).unwrap();
        assert_eq!(report.candidates.len(), 2);
        assert_eq!(report.warnings.len(), 1);

        let first = &report.candidates[0].bookmark;
        assert_eq!(first.folder, vec!["Work"]);
        assert_eq!(first.name, "Prod Server");
        assert_eq!(first.protocol, Protocol::Sftp);
        assert_eq!(first.port, 2200);
        assert_eq!(first.initial_path.as_deref(), Some("/srv/app"));
        match &first.auth {
            AuthMethod::Password(p) => assert_eq!(p.expose(), "hunter2"),
            other => panic!("expected Password, got {other:?}"),
        }

        let second = &report.candidates[1].bookmark;
        assert_eq!(second.name, "Broken Pass");
        assert_eq!(second.protocol, Protocol::FtpsExplicit);
        assert_eq!(second.auth, AuthMethod::Prompt);
        assert!(matches!(
            report.warnings[0],
            ImportWarning::PasswordDecodeFailed { .. }
        ));
    }
}
