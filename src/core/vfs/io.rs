use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

use super::VfsError;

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

/// `AsyncWrite` adapter that flushes the written payload via an async upload future on `shutdown()`.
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
