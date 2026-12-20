use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, StreamExt};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

use super::{
    BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, EntryKind, FileSystem, Protocol, VfsError,
    VfsPath,
};
use crate::core::vault::SecretString;

type HmacSha256 = Hmac<Sha256>;

/// URI encoding set matching AWS SigV4 rules (unreserved: A-Z a-z 0-9 - _ . ~).
const AWS_URI_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Configuration for S3-compatible object storage (AWS S3, Hetzner, Cloudflare R2, MinIO).
#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
    pub force_path_style: bool,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("force_path_style", &self.force_path_style)
            .finish()
    }
}

/// Pure-Rust S3 VFS backend using `reqwest` (`rustls`), AWS SigV4, and `quick-xml`.
pub struct S3Fs {
    client: Client,
    config: S3Config,
}

impl S3Fs {
    pub fn new(config: S3Config) -> Result<Self, VfsError> {
        let client = Client::builder()
            .build()
            .map_err(|e| VfsError::Protocol(format!("http client init failed: {e}")))?;
        Ok(Self { client, config })
    }

    fn object_key(path: &VfsPath) -> String {
        path.as_str().trim_start_matches('/').to_string()
    }

    fn build_url_and_host(
        &self,
        key: &str,
        query: &[(String, String)],
    ) -> (String, String, String) {
        let ep = self.config.endpoint.trim_end_matches('/');
        let (scheme, rest) = ep.split_once("://").unwrap_or(("https", ep));

        let encoded_key = encode_s3_path(key);
        let (host, canonical_uri) = if self.config.force_path_style {
            let uri = if encoded_key.is_empty() {
                format!("/{}", self.config.bucket)
            } else {
                format!("/{}/{}", self.config.bucket, encoded_key)
            };
            (rest.to_string(), uri)
        } else {
            let host = format!("{}.{}", self.config.bucket, rest);
            let uri = format!("/{encoded_key}");
            (host, uri)
        };

        let canonical_query = build_canonical_query(query);
        let url = if canonical_query.is_empty() {
            format!("{scheme}://{host}{canonical_uri}")
        } else {
            format!("{scheme}://{host}{canonical_uri}?{canonical_query}")
        };
        (url, host, canonical_uri)
    }

    fn signed_headers(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        query: &[(String, String)],
        payload_hash: &str,
        extra: &[(String, String)],
    ) -> Result<HeaderMap, VfsError> {
        let now = Utc::now();
        let headers = sign_v4_headers(
            method,
            host,
            canonical_uri,
            query,
            payload_hash,
            extra,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            self.config.session_token.as_ref().map(SecretString::expose),
            &self.config.region,
            now,
        );

        let mut map = HeaderMap::new();
        for (k, v) in headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| VfsError::Protocol(format!("invalid header name {k}: {e}")))?;
            let val = HeaderValue::from_str(&v)
                .map_err(|e| VfsError::Protocol(format!("invalid header value: {e}")))?;
            map.insert(name, val);
        }
        Ok(map)
    }

    fn map_status(path: &VfsPath, status: StatusCode, body: &str) -> VfsError {
        match status {
            StatusCode::NOT_FOUND => VfsError::NotFound(path.to_string()),
            StatusCode::FORBIDDEN => VfsError::PermissionDenied(path.to_string()),
            StatusCode::UNAUTHORIZED => VfsError::AuthFailed(body.to_string()),
            StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => {
                VfsError::Timeout(path.to_string())
            }
            _ => VfsError::Protocol(format!("S3 HTTP {}: {}", status.as_u16(), body)),
        }
    }
}

/// Compute AWS Signature Version 4 headers (`Authorization`, `x-amz-date`, `x-amz-content-sha256`, ...).
#[allow(clippy::too_many_arguments)]
pub fn sign_v4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query: &[(String, String)],
    payload_hash: &str,
    extra_headers: &[(String, String)],
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    now: DateTime<Utc>,
) -> BTreeMap<String, String> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".into(), host.to_string());
    headers.insert("x-amz-content-sha256".into(), payload_hash.to_string());
    headers.insert("x-amz-date".into(), amz_date.clone());
    if let Some(tok) = session_token {
        headers.insert("x-amz-security-token".into(), tok.to_string());
    }
    for (k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_keys.push(k.as_str());
    }
    let signed_headers = signed_keys.join(";");
    let canonical_query = build_canonical_query(query);

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut out = headers;
    out.remove("host"); // reqwest sets Host automatically from URL
    out.insert("authorization".into(), authorization);
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn encode_s3_path(key: &str) -> String {
    key.split('/')
        .map(|seg| utf8_percent_encode(seg, AWS_URI_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn build_canonical_query(params: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| {
            (
                utf8_percent_encode(k, AWS_URI_ENCODE_SET).to_string(),
                utf8_percent_encode(v, AWS_URI_ENCODE_SET).to_string(),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[async_trait]
impl FileSystem for S3Fs {
    fn scheme(&self) -> Protocol {
        Protocol::S3
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_resume: false,
            supports_server_side_move: false,
            supports_permissions: false,
            supports_symlinks: false,
        }
    }

    async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
        Ok(vec![VfsPath::remote("/")])
    }

    async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
        let mut prefix = Self::object_key(path);
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        let mut query = vec![
            ("delimiter".into(), "/".into()),
            ("list-type".into(), "2".into()),
        ];
        if !prefix.is_empty() {
            query.push(("prefix".into(), prefix.clone()));
        }

        let (url, host, uri) = self.build_url_and_host("", &query);
        let empty_hash = sha256_hex(b"");
        let headers = self.signed_headers("GET", &host, &uri, &query, &empty_hash, &[])?;

        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;

        let status = resp.status();
        let xml = resp
            .text()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
        if !status.is_success() {
            return Err(Self::map_status(path, status, &xml));
        }

        parse_list_objects_v2(&xml, &prefix)
    }

    async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
        if path.as_str() == "/" {
            return Ok(Entry {
                name: "/".into(),
                path: VfsPath::remote("/"),
                kind: EntryKind::Dir,
                size: 0,
                modified: None,
                permissions: None,
                is_hidden: false,
            });
        }

        let key = Self::object_key(path);
        let (url, host, uri) = self.build_url_and_host(&key, &[]);
        let empty_hash = sha256_hex(b"");
        let headers = self.signed_headers("HEAD", &host, &uri, &[], &empty_hash, &[])?;

        let resp = self
            .client
            .head(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;

        if resp.status().is_success() {
            let size = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let modified = resp
                .headers()
                .get(reqwest::header::LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| DateTime::parse_from_rfc2822(s).ok())
                .map(SystemTime::from);
            return Ok(Entry {
                name: path.file_name().unwrap_or_default().to_string(),
                path: path.clone(),
                kind: EntryKind::File,
                size,
                modified,
                permissions: None,
                is_hidden: false,
            });
        }

        Err(Self::map_status(path, resp.status(), ""))
    }

    async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
        let mut key = Self::object_key(path);
        if !key.ends_with('/') {
            key.push('/');
        }
        let (url, host, uri) = self.build_url_and_host(&key, &[]);
        let empty_hash = sha256_hex(b"");
        let headers = self.signed_headers("PUT", &host, &uri, &[], &empty_hash, &[])?;

        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .body(Bytes::new())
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

    async fn remove(&self, path: &VfsPath, recursive: bool) -> Result<(), VfsError> {
        if recursive {
            let children = self.list_dir(path).await.unwrap_or_default();
            for child in children {
                self.remove(&child.path, child.is_dir()).await?;
            }
        }

        let key = Self::object_key(path);
        let (url, host, uri) = self.build_url_and_host(&key, &[]);
        let empty_hash = sha256_hex(b"");
        let headers = self.signed_headers("DELETE", &host, &uri, &[], &empty_hash, &[])?;

        let resp = self
            .client
            .delete(&url)
            .headers(headers)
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
        let src_key = Self::object_key(from);
        let dst_key = Self::object_key(to);
        let copy_source = format!("/{}/{}", self.config.bucket, encode_s3_path(&src_key));

        let (url, host, uri) = self.build_url_and_host(&dst_key, &[]);
        let empty_hash = sha256_hex(b"");
        let extra = vec![("x-amz-copy-source".into(), copy_source)];
        let headers = self.signed_headers("PUT", &host, &uri, &[], &empty_hash, &extra)?;

        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Self::map_status(to, status, &body));
        }

        self.remove(from, false).await
    }

    async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError> {
        let key = Self::object_key(path);
        let (url, host, uri) = self.build_url_and_host(&key, &[]);
        let empty_hash = sha256_hex(b"");
        let mut extra = Vec::new();
        if offset > 0 {
            extra.push(("range".into(), format!("bytes={offset}-")));
        }
        let headers = self.signed_headers("GET", &host, &uri, &[], &empty_hash, &extra)?;

        let resp = self
            .client
            .get(&url)
            .headers(headers)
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
        let key = Self::object_key(path);
        let (url, host, uri) = self.build_url_and_host(&key, &[]);
        let headers = self.signed_headers("PUT", &host, &uri, &[], "UNSIGNED-PAYLOAD", &[])?;

        let client = self.client.clone();
        let path_owned = path.clone();

        Ok(Box::pin(BufferedHttpPutWriter::new(
            move |body: Bytes| async move {
                let resp = client
                    .request(Method::PUT, &url)
                    .headers(headers)
                    .body(body)
                    .send()
                    .await
                    .map_err(|e| VfsError::ConnectionLost(e.to_string()))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    return Err(Self::map_status(&path_owned, status, &text));
                }
                Ok(())
            },
        )))
    }

    async fn disconnect(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

fn parse_list_objects_v2(xml: &str, prefix: &str) -> Result<Vec<Entry>, VfsError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut in_contents = false;
    let mut in_common_prefixes = false;
    let mut current_tag = String::new();

    let mut key = String::new();
    let mut size = 0u64;
    let mut modified: Option<SystemTime> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match name.as_str() {
                    "Contents" => {
                        in_contents = true;
                        key.clear();
                        size = 0;
                        modified = None;
                    }
                    "CommonPrefixes" => {
                        in_common_prefixes = true;
                        key.clear();
                    }
                    _ => current_tag = name,
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| VfsError::Protocol(err.to_string()))?
                    .into_owned();
                if in_contents {
                    match current_tag.as_str() {
                        "Key" => key = text,
                        "Size" => size = text.parse().unwrap_or(0),
                        "LastModified" => {
                            modified = DateTime::parse_from_rfc3339(&text)
                                .ok()
                                .map(SystemTime::from);
                        }
                        _ => {}
                    }
                } else if in_common_prefixes && current_tag == "Prefix" {
                    key = text;
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "Contents" && in_contents {
                    in_contents = false;
                    let rel = key.strip_prefix(prefix).unwrap_or(&key);
                    if !rel.is_empty() && !rel.ends_with('/') {
                        entries.push(Entry {
                            name: rel.to_string(),
                            path: VfsPath::remote(format!("/{key}")),
                            kind: EntryKind::File,
                            size,
                            modified,
                            permissions: None,
                            is_hidden: rel.starts_with('.'),
                        });
                    }
                } else if name == "CommonPrefixes" && in_common_prefixes {
                    in_common_prefixes = false;
                    let trimmed = key.trim_end_matches('/');
                    let rel = trimmed
                        .strip_prefix(prefix)
                        .unwrap_or(trimmed)
                        .trim_end_matches('/');
                    if !rel.is_empty() {
                        entries.push(Entry {
                            name: rel.to_string(),
                            path: VfsPath::remote(format!("/{trimmed}")),
                            kind: EntryKind::Dir,
                            size: 0,
                            modified: None,
                            permissions: None,
                            is_hidden: rel.starts_with('.'),
                        });
                    }
                } else {
                    current_tag.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(VfsError::Protocol(format!("S3 XML error: {e}"))),
            _ => {}
        }
    }

    Ok(entries)
}

/// Adapter turning a `reqwest` byte stream into `tokio::io::AsyncRead`.
pub(crate) struct BytesStreamReader<S> {
    stream: Pin<Box<S>>,
    buf: Bytes,
}

impl<S> BytesStreamReader<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
{
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream: Box::pin(stream),
            buf: Bytes::new(),
        }
    }
}

impl<S> AsyncRead for BytesStreamReader<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + Unpin + 'static,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buf.is_empty() {
            let n = self.buf.len().min(out.remaining());
            out.put_slice(&self.buf.split_to(n));
            return Poll::Ready(Ok(()));
        }

        match self.stream.as_mut().poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(mut chunk))) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(out.remaining());
                out.put_slice(&chunk.split_to(n));
                if !chunk.is_empty() {
                    self.buf = chunk;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

type UploadFuture = Pin<Box<dyn std::future::Future<Output = Result<(), VfsError>> + Send>>;
type UploadFn = Box<dyn FnOnce(Bytes) -> UploadFuture + Send>;

/// `AsyncWrite` adapter that flushes the written payload via an async HTTP PUT future on `shutdown()`.
pub(crate) struct BufferedHttpPutWriter {
    buf: Vec<u8>,
    uploader: Option<UploadFn>,
    inflight: Option<oneshot::Receiver<Result<(), VfsError>>>,
}

impl BufferedHttpPutWriter {
    pub(crate) fn new<F, Fut>(uploader: F) -> Self
    where
        F: FnOnce(Bytes) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), VfsError>> + Send + 'static,
    {
        Self {
            buf: Vec::new(),
            uploader: Some(Box::new(move |b| Box::pin(uploader(b)))),
            inflight: None,
        }
    }
}

impl AsyncWrite for BufferedHttpPutWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.buf.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.inflight.is_none()
            && let Some(uploader) = self.uploader.take()
        {
            let payload = Bytes::from(std::mem::take(&mut self.buf));
            let (tx, rx) = oneshot::channel();
            tokio::spawn(async move {
                let res = uploader(payload).await;
                let _ = tx.send(res);
            });
            self.inflight = Some(rx);
        }

        if let Some(ref mut rx) = self.inflight {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(Ok(()))) => {
                    self.inflight = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Ok(Err(e))) => {
                    self.inflight = None;
                    Poll::Ready(Err(io::Error::other(e.to_string())))
                }
                Poll::Ready(Err(_)) => {
                    self.inflight = None;
                    Poll::Ready(Err(io::Error::other("upload task cancelled")))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn test_sigv4_signing_deterministic() {
        let fixed_time = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let headers = sign_v4_headers(
            "GET",
            "s3.eu-central-1.amazonaws.com",
            "/my-bucket",
            &[("list-type".into(), "2".into())],
            &sha256_hex(b""),
            &[],
            "AKIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "eu-central-1",
            fixed_time,
        );
        let auth = headers.get("authorization").unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261220/eu-central-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(headers.get("x-amz-date").unwrap(), "20261220T120000Z");
    }

    #[tokio::test]
    async fn test_s3_list_stat_read_write_remove_against_mock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                let response = if first_line.starts_with("GET /mybucket?delimiter=%2F&list-type=2")
                {
                    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Contents>
    <Key>hello.txt</Key>
    <Size>11</Size>
    <LastModified>2026-12-20T10:00:00Z</LastModified>
  </Contents>
  <CommonPrefixes>
    <Prefix>docs/</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    )
                } else if first_line.starts_with("HEAD /mybucket/hello.txt") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n".to_string()
                } else if first_line.starts_with("GET /mybucket/hello.txt") {
                    let body = if req.to_ascii_lowercase().contains("range: bytes=6-") {
                        "world"
                    } else {
                        "hello world"
                    };
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if first_line.starts_with("PUT /mybucket/new.txt") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if first_line.starts_with("DELETE /mybucket/new.txt") {
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };

                sock.write_all(response.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let fs = S3Fs::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".into(),
            bucket: "mybucket".into(),
            access_key_id: "TESTKEY".into(),
            secret_access_key: SecretString::new("TESTSECRET"),
            session_token: None,
            force_path_style: true,
        })
        .unwrap();

        let entries = fs.list_dir(&VfsPath::remote("/")).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .any(|e| e.name == "hello.txt" && e.size == 11)
        );
        assert!(entries.iter().any(|e| e.name == "docs" && e.is_dir()));

        let st = fs.stat(&VfsPath::remote("/hello.txt")).await.unwrap();
        assert_eq!(st.size, 11);

        let mut reader = fs
            .open_read(&VfsPath::remote("/hello.txt"), 6)
            .await
            .unwrap();
        let mut content = String::new();
        reader.read_to_string(&mut content).await.unwrap();
        assert_eq!(content, "world");

        let mut writer = fs
            .open_write(&VfsPath::remote("/new.txt"), Some(4), 0)
            .await
            .unwrap();
        writer.write_all(b"test").await.unwrap();
        writer.shutdown().await.unwrap();

        fs.remove(&VfsPath::remote("/new.txt"), false)
            .await
            .unwrap();

        server.await.unwrap();
    }
}
