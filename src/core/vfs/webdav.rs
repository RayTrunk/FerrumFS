use std::fmt;
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::DateTime;
use percent_encoding::percent_decode_str;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::{Client, Method, RequestBuilder, StatusCode};

use super::s3::{BufferedHttpPutWriter, BytesStreamReader};
use super::{
    BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, EntryKind, FileSystem, Protocol, VfsError,
    VfsPath,
};
use crate::core::vault::SecretString;

/// Authentication options for WebDAV / WebDAVS.
#[derive(Clone)]
pub enum WebDavAuth {
    None,
    Basic {
        username: String,
        password: SecretString,
    },
    Bearer(SecretString),
}

impl fmt::Debug for WebDavAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebDavAuth::None => f.write_str("None"),
            WebDavAuth::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            WebDavAuth::Bearer(_) => f.write_str("Bearer([REDACTED])"),
        }
    }
}

/// Configuration for `WebDavFs`.
#[derive(Debug, Clone)]
pub struct WebDavConfig {
    pub base_url: String,
    pub auth: WebDavAuth,
}

/// Pure-Rust WebDAV / WebDAVS VFS backend using `reqwest` (`rustls`) and `quick-xml`.
pub struct WebDavFs {
    client: Client,
    config: WebDavConfig,
    is_secure: bool,
}

impl WebDavFs {
    pub fn new(config: WebDavConfig) -> Result<Self, VfsError> {
        let is_secure = config.base_url.starts_with("https://");
        let client = Client::builder()
            .build()
            .map_err(|e| VfsError::Protocol(format!("http client init failed: {e}")))?;
        Ok(Self {
            client,
            config,
            is_secure,
        })
    }

    fn url_for(&self, path: &VfsPath) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        if path.as_str() == "/" {
            format!("{base}/")
        } else {
            format!("{base}{}", path.as_str())
        }
    }

    fn apply_auth(&self, req: RequestBuilder) -> RequestBuilder {
        match &self.config.auth {
            WebDavAuth::None => req,
            WebDavAuth::Basic { username, password } => {
                req.basic_auth(username, Some(password.expose()))
            }
            WebDavAuth::Bearer(token) => req.bearer_auth(token.expose()),
        }
    }

    fn map_status(path: &VfsPath, status: StatusCode, body: &str) -> VfsError {
        match status {
            StatusCode::NOT_FOUND => VfsError::NotFound(path.to_string()),
            StatusCode::FORBIDDEN => VfsError::PermissionDenied(path.to_string()),
            StatusCode::UNAUTHORIZED => VfsError::AuthFailed(body.to_string()),
            StatusCode::METHOD_NOT_ALLOWED => VfsError::AlreadyExists(path.to_string()),
            StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => {
                VfsError::Timeout(path.to_string())
            }
            _ => VfsError::Protocol(format!("WebDAV HTTP {}: {}", status.as_u16(), body)),
        }
    }

    async fn propfind(&self, path: &VfsPath, depth: &str) -> Result<Vec<Entry>, VfsError> {
        let method = Method::from_bytes(b"PROPFIND").expect("valid HTTP method");
        let url = self.url_for(path);
        let req = self
            .apply_auth(self.client.request(method, &url))
            .header("Depth", depth)
            .header("Content-Type", "application/xml; charset=utf-8")
            .body(
                r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>"#,
            );

        let resp = req
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;

        let status = resp.status();
        let xml = resp
            .text()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
        if !status.is_success() && status != StatusCode::MULTI_STATUS {
            return Err(Self::map_status(path, status, &xml));
        }

        parse_multistatus_xml(&xml, path, depth == "1")
    }
}

#[async_trait]
impl FileSystem for WebDavFs {
    fn scheme(&self) -> Protocol {
        if self.is_secure {
            Protocol::WebDavs
        } else {
            Protocol::WebDav
        }
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_resume: false,
            supports_server_side_move: true,
            supports_permissions: false,
            supports_symlinks: false,
        }
    }

    async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
        Ok(vec![VfsPath::remote("/")])
    }

    async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
        self.propfind(path, "1").await
    }

    async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
        let mut items = self.propfind(path, "0").await?;
        items
            .pop()
            .ok_or_else(|| VfsError::NotFound(path.to_string()))
    }

    async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
        let method = Method::from_bytes(b"MKCOL").expect("valid HTTP method");
        let resp = self
            .apply_auth(self.client.request(method, self.url_for(path)))
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Self::map_status(path, status, &body));
        }
        Ok(())
    }

    async fn remove(&self, path: &VfsPath, _recursive: bool) -> Result<(), VfsError> {
        let resp = self
            .apply_auth(self.client.delete(self.url_for(path)))
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() && resp.status() != StatusCode::NO_CONTENT {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Self::map_status(path, status, &body));
        }
        Ok(())
    }

    async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        let method = Method::from_bytes(b"MOVE").expect("valid HTTP method");
        let resp = self
            .apply_auth(self.client.request(method, self.url_for(from)))
            .header("Destination", self.url_for(to))
            .header("Overwrite", "T")
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Self::map_status(from, status, &body));
        }
        Ok(())
    }

    async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError> {
        let mut req = self.apply_auth(self.client.get(self.url_for(path)));
        if offset > 0 {
            req = req.header("Range", format!("bytes={offset}-"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Self::map_status(path, status, &body));
        }
        Ok(Box::pin(BytesStreamReader::new(resp.bytes_stream())))
    }

    async fn open_write(
        &self,
        path: &VfsPath,
        _total_size: Option<u64>,
        _offset: u64,
    ) -> Result<BoxAsyncWrite, VfsError> {
        let url = self.url_for(path);
        let client = self.client.clone();
        let auth = self.config.auth.clone();
        let path_owned = path.clone();

        Ok(Box::pin(BufferedHttpPutWriter::new(move |body: Bytes| async move {
            let mut req = client.put(&url).body(body);
            req = match &auth {
                WebDavAuth::None => req,
                WebDavAuth::Basic { username, password } => {
                    req.basic_auth(username, Some(password.expose()))
                }
                WebDavAuth::Bearer(tok) => req.bearer_auth(tok.expose()),
            };
            let resp = req
                .send()
                .await
                .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(Self::map_status(&path_owned, status, &text));
            }
            Ok(())
        })))
    }

    async fn disconnect(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

fn parse_multistatus_xml(
    xml: &str,
    base_path: &VfsPath,
    skip_self: bool,
) -> Result<Vec<Entry>, VfsError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut in_response = false;
    let mut current_tag = String::new();

    let mut href = String::new();
    let mut is_dir = false;
    let mut size = 0u64;
    let mut modified: Option<SystemTime> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name.eq_ignore_ascii_case("response") {
                    in_response = true;
                    href.clear();
                    is_dir = false;
                    size = 0;
                    modified = None;
                } else if in_response {
                    if name.eq_ignore_ascii_case("collection") {
                        is_dir = true;
                    }
                    current_tag = name.to_ascii_lowercase();
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if in_response && name.eq_ignore_ascii_case("collection") {
                    is_dir = true;
                }
            }
            Ok(Event::Text(e)) => {
                if !in_response {
                    continue;
                }
                let text = e
                    .unescape()
                    .map_err(|err| VfsError::Protocol(err.to_string()))?
                    .into_owned();
                match current_tag.as_str() {
                    "href" => href = text,
                    "getcontentlength" => size = text.parse().unwrap_or(0),
                    "getlastmodified" => {
                        modified = DateTime::parse_from_rfc2822(&text)
                            .ok()
                            .map(SystemTime::from);
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name.eq_ignore_ascii_case("response") && in_response {
                    in_response = false;
                    let decoded_href = percent_decode_str(&href).decode_utf8_lossy().into_owned();
                    let entry_path = VfsPath::remote(&decoded_href);
                    if skip_self && entry_path == *base_path {
                        continue;
                    }
                    let entry_name = entry_path
                        .file_name()
                        .unwrap_or("/")
                        .to_string();
                    entries.push(Entry {
                        is_hidden: entry_name.starts_with('.'),
                        name: entry_name,
                        path: entry_path,
                        kind: if is_dir {
                            EntryKind::Dir
                        } else {
                            EntryKind::File
                        },
                        size: if is_dir { 0 } else { size },
                        modified,
                        permissions: None,
                    });
                } else {
                    current_tag.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(VfsError::Protocol(format!("WebDAV XML error: {e}"))),
            _ => {}
        }
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn test_webdav_propfind_mkcol_get_put_move_delete_against_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                let response = if first_line.starts_with("PROPFIND /") {
                    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/notes.txt</D:href>
    <D:propstat><D:prop><D:resourcetype/><D:getcontentlength>12</D:getcontentlength></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/photos/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;
                    format!(
                        "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    )
                } else if first_line.starts_with("MKCOL /newdir") {
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if first_line.starts_with("PUT /upload.txt") {
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if first_line.starts_with("GET /notes.txt") {
                    let body = "hello webdav";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if first_line.starts_with("MOVE /upload.txt") {
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if first_line.starts_with("DELETE /moved.txt") {
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };

                sock.write_all(response.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let fs = WebDavFs::new(WebDavConfig {
            base_url: format!("http://{addr}"),
            auth: WebDavAuth::Basic {
                username: "alice".into(),
                password: SecretString::new("secret"),
            },
        })
        .unwrap();

        let list = fs.list_dir(&VfsPath::remote("/")).await.unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|e| e.name == "notes.txt" && e.size == 12));
        assert!(list.iter().any(|e| e.name == "photos" && e.is_dir()));

        fs.mkdir(&VfsPath::remote("/newdir")).await.unwrap();

        let mut w = fs
            .open_write(&VfsPath::remote("/upload.txt"), Some(3), 0)
            .await
            .unwrap();
        w.write_all(b"abc").await.unwrap();
        w.shutdown().await.unwrap();

        let mut r = fs.open_read(&VfsPath::remote("/notes.txt"), 0).await.unwrap();
        let mut s = String::new();
        r.read_to_string(&mut s).await.unwrap();
        assert_eq!(s, "hello webdav");

        fs.rename(&VfsPath::remote("/upload.txt"), &VfsPath::remote("/moved.txt"))
            .await
            .unwrap();
        fs.remove(&VfsPath::remote("/moved.txt"), false)
            .await
            .unwrap();

        server.await.unwrap();
    }
}
