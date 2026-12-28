use crate::ClientTls;
use anyhow::{Context, Result, ensure};
use calibox_link::tls::server_acceptor;
use calibox_transport::{Stream, tls::ServerTls};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::{
    cell::RefCell,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs},
};

const TLS_READ_BUF_CAP: usize = 64 * 1024;
const TLS_READ_POOL_MAX: usize = 8;
const TLS_WRITE_BUF_LIMIT: usize = 256 * 1024;

thread_local! {
    static TLS_READ_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

fn checkin_read_buf(buf: Box<[u8]>) {
    if buf.len() == TLS_READ_BUF_CAP {
        let _ = TLS_READ_POOL.try_with(|p| {
            let mut p = p.borrow_mut();
            if p.len() < TLS_READ_POOL_MAX {
                p.push(buf);
            }
        });
    }
}

pub(crate) struct ReadBuffered<S> {
    inner: S,
    buf: Option<Box<[u8]>>,
    pos: usize,
    len: usize,
    buffering: bool,
}

impl<S> ReadBuffered<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            buf: None,
            pos: 0,
            len: 0,
            buffering: false,
        }
    }

    fn release(&mut self) {
        if let Some(buf) = self.buf.take() {
            checkin_read_buf(buf);
        }
        self.pos = 0;
        self.len = 0;
    }
}

impl<S> Drop for ReadBuffered<S> {
    fn drop(&mut self) {
        self.release();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadBuffered<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let Some(ref b) = this.buf {
            let take = (this.len - this.pos).min(buf.remaining());
            buf.put_slice(&b[this.pos..this.pos + take]);
            this.pos += take;
            if this.pos >= this.len {
                this.release();
            }
            return Poll::Ready(Ok(()));
        }
        if !this.buffering || buf.remaining() >= TLS_READ_BUF_CAP {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let mut b = TLS_READ_POOL
            .with(|p| p.borrow_mut().pop())
            .unwrap_or_else(|| vec![0u8; TLS_READ_BUF_CAP].into_boxed_slice());
        let mut tmp = ReadBuf::new(&mut b);
        match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
            Poll::Pending => {
                checkin_read_buf(b);
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                checkin_read_buf(b);
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(())) => {
                let n = tmp.filled().len();
                let take = n.min(buf.remaining());
                if take > 0 {
                    buf.put_slice(&b[..take]);
                }
                if take < n {
                    this.buf = Some(b);
                    this.pos = take;
                    this.len = n;
                } else {
                    checkin_read_buf(b);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadBuffered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) type ClientTlsStream = TlsStream<ReadBuffered<Stream>>;

pub fn acceptor(tls: ServerTls) -> Result<TlsAcceptor> {
    let http1 = |alpn: &Vec<String>| alpn.iter().all(|protocol| protocol == "http/1.1");
    ensure!(
        tls.alpn.as_ref().is_none_or(http1),
        "the HTTPS inbound only supports alpn: [http/1.1]"
    );
    server_acceptor(&tls)
}

pub struct Client {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl Client {
    pub fn new(server: &str, tls: Option<&ClientTls>) -> Result<Self> {
        let name = tls.and_then(|t| t.server_name.as_deref()).unwrap_or(server);
        let name =
            ServerName::try_from(name.to_owned()).context("invalid proxy TLS server name")?;
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = tls.and_then(|t| t.ca_file.as_ref()) {
            let certs = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
            ensure!(!certs.is_empty(), "empty CA file");
            for cert in certs {
                roots.add(cert)?;
            }
        }
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name,
        })
    }

    pub(crate) async fn connect(&self, socket: Stream) -> Result<ClientTlsStream> {
        let mut stream = self
            .connector
            .connect_with(self.name.clone(), ReadBuffered::new(socket), |conn| {
                conn.set_buffer_limit(Some(TLS_WRITE_BUF_LIMIT));
            })
            .await?;
        stream.get_mut().0.buffering = true;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    struct CountingStream {
        inner: TcpStream,
        counting: Arc<AtomicBool>,
        reads: Arc<AtomicUsize>,
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(res, Poll::Ready(Ok(())))
                && buf.filled().len() > before
                && self.counting.load(Ordering::Relaxed)
            {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            res
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
        }
        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn make_tls_pair() -> Result<(tempfile::TempDir, TlsAcceptor, Client)> {
        let dir = tempfile::tempdir()?;
        let tls_cert = rcgen::generate_simple_self_signed(vec!["tls.test".into()])?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, tls_cert.cert.pem())?;
        std::fs::write(&key, tls_cert.key_pair.serialize_pem())?;
        let srv_cfg: ServerTls = serde_json::from_value(serde_json::json!({
            "certs": [{"cert-file": cert, "key-file": key}]
        }))?;
        let acc = acceptor(srv_cfg)?;
        let cli = Client::new(
            "127.0.0.1",
            Some(&ClientTls {
                server_name: Some("tls.test".into()),
                ca_file: Some(cert),
            }),
        )?;
        Ok((dir, acc, cli))
    }

    #[tokio::test]
    async fn tls_client_buffers_ciphertext_reads_and_completes_clean_eof() -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let (_dir, acc, cli) = make_tls_pair()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let payload: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
            let srv_payload = payload.clone();

            let srv = tokio::spawn(async move {
                let (raw, _) = listener.accept().await.unwrap();
                let mut tls = acc.accept(raw).await.unwrap();
                // Wait for client ready signal so all 64 KiB are written after counting starts.
                let mut go = [0u8; 1];
                tls.read_exact(&mut go).await.unwrap();
                tls.write_all(&srv_payload).await.unwrap();
                tls.shutdown().await.unwrap();
            });

            let raw = TcpStream::connect(addr).await?;
            let counting = Arc::new(AtomicBool::new(false));
            let reads = Arc::new(AtomicUsize::new(0));
            let wrapped: Stream = Box::new(CountingStream {
                inner: raw,
                counting: counting.clone(),
                reads: reads.clone(),
            });
            let mut tls = cli.connect(wrapped).await?;
            counting.store(true, Ordering::Relaxed);
            tls.write_all(b"G").await?;
            tls.flush().await?;

            // Let all 4 TLS records settle into the socket buffer so buffering batches them.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut got = Vec::with_capacity(payload.len());
            tls.read_to_end(&mut got).await?;
            assert_eq!(got, payload);
            assert!(
                tls.get_mut().0.buf.is_none(),
                "idle ReadBuffered must release its 64 KiB buffer after draining"
            );
            let n_reads = reads.load(Ordering::Relaxed);
            assert!(
                n_reads <= 8,
                "expected buffered ciphertext reads (<= 8 calls for 64 KiB), got {n_reads}"
            );
            srv.await?;
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn tls_client_delivers_data_before_unclean_eof_error() -> Result<()> {
        timeout(Duration::from_secs(5), async {
            let (_dir, acc, cli) = make_tls_pair()?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let payload = vec![0x5au8; 32 * 1024];
            let srv_payload = payload.clone();

            let srv = tokio::spawn(async move {
                let (raw, _) = listener.accept().await.unwrap();
                let mut tls = acc.accept(raw).await.unwrap();
                tls.write_all(&srv_payload).await.unwrap();
                tls.flush().await.unwrap();
                // Drop without TLS close_notify to simulate abrupt truncation.
                let (raw, _) = tls.into_inner();
                drop(raw);
            });

            let raw = TcpStream::connect(addr).await?;
            let mut tls = cli.connect(Box::new(raw)).await?;
            let mut got = Vec::new();
            let mut buf = vec![0u8; 128 * 1024];
            let mut saw_err = None;
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(err) => {
                        saw_err = Some(err);
                        break;
                    }
                }
            }
            assert_eq!(
                got, payload,
                "all valid records must be delivered before error"
            );
            let err = saw_err.expect("abrupt EOF without close_notify must return an error");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            srv.await?;
            Ok(())
        })
        .await?
    }
}
