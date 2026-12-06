//! ME55 adaptation: bound HTTP header input before soketto assembles a response.
use futures::{
    io::{AsyncRead, AsyncWrite},
    ready,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

pub(crate) const MAX_HTTP_HEADERS: usize = 16 * 1024;

pub(crate) struct HandshakeIo<T> {
    inner: T,
    remaining: usize,
    tail: [u8; 4],
    complete: bool,
}

impl<T> HandshakeIo<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            remaining: MAX_HTTP_HEADERS,
            tail: [0; 4],
            complete: false,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for HandshakeIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.complete {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if this.remaining == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers exceed 16 KiB",
            )));
        }
        let limit = buf.len().min(this.remaining);
        let n = ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf[..limit]))?;
        for byte in &buf[..n] {
            this.remaining -= 1;
            this.tail.rotate_left(1);
            this.tail[3] = *byte;
            if this.tail == *b"\r\n\r\n" {
                this.complete = true;
                break;
            }
        }
        Poll::Ready(Ok(n))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for HandshakeIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}
