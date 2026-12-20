use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use quick_xml::Reader;
use quick_xml::events::Event;

use super::{ImportCandidate, ImportError, ImportReport, ImportSource, ImportWarning};
use crate::core::vault::{AuthMethod, Bookmark, ProtocolExtras, SecretString};
use crate::core::vfs::Protocol;

#[derive(Default)]
struct RawServer {
    name: String,
    host: String,
    port: Option<u16>,
    protocol: String,
    logon_type: String,
    user: String,
    pass_text: String,
    pass_encoding: String,
    key_file: String,
    remote_dir: String,
}

/// Parse FileZilla `sitemanager.xml` into `ImportReport` with folder hierarchy preserved.
/// Base64-encoded passwords are decoded into `SecretString`; `encoding="crypt"` (master password)
/// emits `ImportWarning::MasterPasswordProtected` and sets `AuthMethod::Prompt`.
pub fn parse_filezilla_xml(xml: &str) -> Result<ImportReport, ImportError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut report = ImportReport::default();
    let mut folder_stack: Vec<String> = Vec::new();
    let mut in_folder_header = false;
    let mut current_server: Option<RawServer> = None;
    let mut current_tag: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match tag.as_str() {
                    "Folder" => {
                        folder_stack.push(String::new());
                        in_folder_header = true;
                    }
                    "Server" => {
                        in_folder_header = false;
                        current_server = Some(RawServer::default());
                    }
                    "Pass" => {
                        if let Some(ref mut srv) = current_server {
                            srv.pass_encoding.clear();
                            for attr in e.attributes().flatten() {
                                if attr.key.as_ref() == b"encoding" {
                                    srv.pass_encoding =
                                        String::from_utf8_lossy(&attr.value).into_owned();
                                }
                            }
                        }
                        current_tag = Some(tag);
                    }
                    _ => {
                        if current_server.is_some() {
                            current_tag = Some(tag);
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| ImportError::Xml(err.to_string()))?
                    .into_owned();
                if let Some(ref mut srv) = current_server {
                    if let Some(ref tag) = current_tag {
                        match tag.as_str() {
                            "Name" => srv.name = text,
                            "Host" => srv.host = text,
                            "Port" => srv.port = text.parse::<u16>().ok(),
                            "Protocol" => srv.protocol = text,
                            "Logontype" => srv.logon_type = text,
                            "User" => srv.user = text,
                            "Pass" => srv.pass_text = text,
                            "Keyfile" => srv.key_file = text,
                            "RemoteDir" => srv.remote_dir = decode_filezilla_remote_dir(&text),
                            _ => {}
                        }
                    }
                } else if in_folder_header
                    && let Some(last) = folder_stack.last_mut()
                    && last.is_empty()
                {
                    *last = text;
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match tag.as_str() {
                    "Folder" => {
                        folder_stack.pop();
                        in_folder_header = false;
                    }
                    "Server" => {
                        if let Some(srv) = current_server.take() {
                            let folder: Vec<String> = folder_stack
                                .iter()
                                .filter(|s| !s.is_empty())
                                .cloned()
                                .collect();
                            convert_server(srv, folder, &mut report);
                        }
                    }
                    _ => {
                        current_tag = None;
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(ImportError::Xml(e.to_string())),
            _ => {}
        }
    }

    Ok(report)
}

fn convert_server(srv: RawServer, folder: Vec<String>, report: &mut ImportReport) {
    let display_name = if srv.name.is_empty() {
        srv.host.clone()
    } else {
        srv.name.clone()
    };

    if srv.host.trim().is_empty() {
        report.warnings.push(ImportWarning::SkippedMalformedEntry {
            label: display_name,
            reason: "missing host".into(),
        });
        return;
    }

    let protocol = match srv.protocol.as_str() {
        "" | "0" => Protocol::Ftp,
        "1" => Protocol::Sftp,
        "3" => Protocol::FtpsImplicit,
        "4" => Protocol::FtpsExplicit,
        "6" => Protocol::S3,
        "7" | "8" => Protocol::WebDavs,
        other => {
            report.warnings.push(ImportWarning::UnsupportedProtocol {
                bookmark_name: display_name.clone(),
                raw: other.to_string(),
            });
            return;
        }
    };

    let auth = match srv.logon_type.as_str() {
        "0" => AuthMethod::Anonymous,
        "2" | "3" => AuthMethod::Prompt,
        "5" => AuthMethod::PrivateKey {
            key_path: if srv.key_file.is_empty() {
                None
            } else {
                Some(srv.key_file)
            },
            embedded_key_id: None,
            passphrase: None,
        },
        _ => decode_filezilla_pass(
            &display_name,
            &srv.pass_encoding,
            &srv.pass_text,
            &mut report.warnings,
        ),
    };

    let mut bm = Bookmark::new(display_name, protocol, srv.host, srv.user, auth);
    bm.folder = folder;
    bm.port = srv.port.unwrap_or_else(|| protocol.default_port());
    bm.initial_path = if srv.remote_dir.is_empty() {
        None
    } else {
        Some(srv.remote_dir)
    };
    bm.extra = ProtocolExtras::default();

    report.candidates.push(ImportCandidate {
        source: ImportSource::FileZilla,
        bookmark: bm,
    });
}

fn decode_filezilla_pass(
    bookmark_name: &str,
    encoding: &str,
    pass_text: &str,
    warnings: &mut Vec<ImportWarning>,
) -> AuthMethod {
    if pass_text.is_empty() {
        return AuthMethod::Prompt;
    }
    match encoding {
        "crypt" => {
            warnings.push(ImportWarning::MasterPasswordProtected {
                bookmark_name: bookmark_name.to_string(),
            });
            AuthMethod::Prompt
        }
        "base64" => match BASE64.decode(pass_text.trim()) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(decoded) => AuthMethod::Password(SecretString::new(decoded)),
                Err(e) => {
                    warnings.push(ImportWarning::PasswordDecodeFailed {
                        bookmark_name: bookmark_name.to_string(),
                        reason: format!("non-UTF8 base64 payload: {e}"),
                    });
                    AuthMethod::Prompt
                }
            },
            Err(e) => {
                warnings.push(ImportWarning::PasswordDecodeFailed {
                    bookmark_name: bookmark_name.to_string(),
                    reason: format!("invalid base64: {e}"),
                });
                AuthMethod::Prompt
            }
        },
        _ => AuthMethod::Password(SecretString::new(pass_text)),
    }
}

/// FileZilla encodes remote directories as `1 0 3 var 3 www` (type prefix_len seg_len seg ...).
fn decode_filezilla_remote_dir(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') {
        return trimmed.to_string();
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 4 && parts[0] == "1" {
        let mut segs = Vec::new();
        let mut i = 2;
        while i + 1 < parts.len() {
            segs.push(parts[i + 1]);
            i += 2;
        }
        if !segs.is_empty() {
            return format!("/{}", segs.join("/"));
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filezilla_folders_base64_and_crypt_warning() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.66.0">
  <Servers>
    <Folder expanded="1">Production
      <Server>
        <Host>sftp.prod.example</Host>
        <Port>2222</Port>
        <Protocol>1</Protocol>
        <Logontype>1</Logontype>
        <User>deploy</User>
        <Pass encoding="base64">c2VjcmV0MTIz</Pass>
        <Name>Prod SFTP</Name>
        <RemoteDir>1 0 3 var 3 www</RemoteDir>
      </Server>
      <Server>
        <Host>ftps.prod.example</Host>
        <Port>21</Port>
        <Protocol>4</Protocol>
        <Logontype>1</Logontype>
        <User>ftpuser</User>
        <Pass encoding="crypt" pubkey="abc">encryptedblob</Pass>
        <Name>Encrypted FTPS</Name>
      </Server>
    </Folder>
  </Servers>
</FileZilla3>"#;

        let report = parse_filezilla_xml(xml).unwrap();
        assert_eq!(report.candidates.len(), 2);
        assert_eq!(report.warnings.len(), 1);

        let first = &report.candidates[0].bookmark;
        assert_eq!(first.name, "Prod SFTP");
        assert_eq!(first.folder, vec!["Production"]);
        assert_eq!(first.protocol, Protocol::Sftp);
        assert_eq!(first.port, 2222);
        assert_eq!(first.initial_path.as_deref(), Some("/var/www"));
        match &first.auth {
            AuthMethod::Password(sec) => assert_eq!(sec.expose(), "secret123"),
            other => panic!("expected Password, got {other:?}"),
        }

        let second = &report.candidates[1].bookmark;
        assert_eq!(second.name, "Encrypted FTPS");
        assert_eq!(second.protocol, Protocol::FtpsExplicit);
        assert_eq!(second.auth, AuthMethod::Prompt);
        assert_eq!(
            report.warnings[0],
            ImportWarning::MasterPasswordProtected {
                bookmark_name: "Encrypted FTPS".into()
            }
        );
    }
}
