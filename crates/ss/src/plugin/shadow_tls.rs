use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use anyhow::{Result, anyhow, bail, ensure};
use calibox_transport::Stream;
use hmac::{Hmac, Mac};
use rand::Rng;
use rustls::pki_types::ServerName;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;

use crate::plugin::v2ray::build_client_tls_config;

type HmacSha1 = Hmac<Sha1>;

const TLS_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE: u8 = 0x16;
const TLS_ALERT: u8 = 0x15;
const TLS_APP_DATA: u8 = 0x17;
const TLS_CLIENT_HELLO: u8 = 0x01;
const TLS_SERVER_HELLO: u8 = 0x02;
const MAX_TLS_PLAINTEXT: usize = 16384;
const HMAC_V2_SIZE: usize = 8;
const HMAC_V3_SIZE: usize = 4;

#[derive(Clone)]
pub(crate) struct ShadowTlsConfig {
    pub(crate) version: u8,
    pub(crate) password: String,
    pub(crate) host: String,
    pub(crate) handshake_server: String,
    pub(crate) strict_mode: bool,
    pub(crate) tls_connector: Option<TlsConnector>,
}

impl ShadowTlsConfig {
    pub(crate) fn build_client(
        version: u8,
        password: String,
        host: String,
        skip_cert_verify: bool,
        strict_mode: bool,
        alpn: Vec<String>,
    ) -> Result<Self> {
        ensure!(
            matches!(version, 2 | 3),
            "shadow-tls version must be 2 or 3"
        );
        ensure!(!password.is_empty(), "shadow-tls requires password");
        ensure!(!host.is_empty(), "shadow-tls requires host");
        let tls_connector = if version == 2 {
            let mut cfg = (*build_client_tls_config(skip_cert_verify)?).clone();
            if !alpn.is_empty() {
                cfg.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
            }
            Some(TlsConnector::from(Arc::new(cfg)))
        } else {
            None
        };
        let handshake_server = default_handshake_addr(&host);
        Ok(Self {
            version,
            password,
            host,
            handshake_server,
            strict_mode,
            tls_connector,
        })
    }

    pub(crate) fn build_server(
        version: u8,
        password: String,
        host: String,
        handshake_server: Option<String>,
        strict_mode: bool,
    ) -> Result<Self> {
        ensure!(
            matches!(version, 2 | 3),
            "shadow-tls version must be 2 or 3"
        );
        ensure!(!password.is_empty(), "shadow-tls requires password");
        let handshake_server = match handshake_server {
            Some(addr) if !addr.is_empty() => addr,
            _ if !host.is_empty() => default_handshake_addr(&host),
            _ => bail!("shadow-tls server requires handshake-server or host"),
        };
        Ok(Self {
            version,
            password,
            host,
            handshake_server,
            strict_mode,
            tls_connector: None,
        })
    }

    pub(crate) async fn wrap_client<S>(&self, stream: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match self.version {
            2 => self.client_v2(stream).await,
            3 => self.client_v3(stream).await,
            _ => bail!("unsupported shadow-tls version"),
        }
    }

    pub(crate) async fn wrap_server<S>(&self, stream: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match self.version {
            2 => self.server_v2_safe(stream).await,
            3 => self.server_v3(stream).await,
            _ => bail!("unsupported shadow-tls version"),
        }
    }

    async fn client_v2<S>(&self, stream: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = self
            .tls_connector
            .as_ref()
            .ok_or_else(|| anyhow!("missing shadow-tls v2 TLS connector"))?;
        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|_| anyhow!("invalid shadow-tls server name"))?;
        let hash_read = HashReadStream::new(stream, &self.password)?;
        let tls_stream = connector.connect(server_name, hash_read).await?;
        let (hash_read, _) = tls_stream.into_inner();
        let digest = hash_read.sum8();
        let inner = hash_read.into_inner();
        Ok(Box::new(ShadowV2Stream::new(
            inner,
            Vec::new(),
            Some(digest),
        )))
    }

    async fn client_v3<S>(&self, mut stream: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client_hello = build_v3_client_hello(&self.host, &self.password)?;
        stream.write_all(&client_hello).await?;
        stream.flush().await?;

        let mut server_random: Option<[u8; 32]> = None;
        let mut read_hmac: Option<HmacSha1> = None;

        loop {
            let frame = read_tls_frame(&mut stream).await?;
            match frame[0] {
                TLS_HANDSHAKE => {
                    if frame.len() >= 11 + 32
                        && frame[TLS_HEADER_LEN] == TLS_SERVER_HELLO
                        && read_hmac.is_none()
                    {
                        let mut sr = [0u8; 32];
                        sr.copy_from_slice(&frame[11..43]);
                        let mut h = hmac_new(&self.password)?;
                        h.update(&sr);
                        let is_tls13 = is_server_hello_tls13(&frame);
                        if self.strict_mode && !is_tls13 {
                            bail!("shadow-tls v3: handshake server does not support TLS 1.3");
                        }
                        server_random = Some(sr);
                        read_hmac = Some(h);
                        if !is_tls13 {
                            break;
                        }
                    }
                }
                TLS_APP_DATA => {
                    if let Some(h) = read_hmac.as_mut() {
                        if frame.len() <= TLS_HEADER_LEN + HMAC_V3_SIZE {
                            bail!("shadow-tls v3: short ApplicationData during handshake");
                        }
                        let tag = &frame[TLS_HEADER_LEN..TLS_HEADER_LEN + HMAC_V3_SIZE];
                        let body = &frame[TLS_HEADER_LEN + HMAC_V3_SIZE..];
                        h.update(body);
                        let expected = h.clone().finalize().into_bytes();
                        if &expected[..HMAC_V3_SIZE] != tag {
                            bail!("shadow-tls v3: handshake HMAC mismatch");
                        }
                        break;
                    }
                }
                TLS_ALERT => bail!("shadow-tls v3: remote TLS alert during handshake"),
                _ => {}
            }
        }

        let sr = server_random.ok_or_else(|| anyhow!("shadow-tls v3: missing ServerRandom"))?;
        let mut hmac_add = hmac_new(&self.password)?;
        hmac_add.update(&sr);
        hmac_add.update(b"C");
        let mut hmac_verify = hmac_new(&self.password)?;
        hmac_verify.update(&sr);
        hmac_verify.update(b"S");
        Ok(Box::new(VerifiedStream::new(
            stream,
            hmac_add,
            hmac_verify,
            read_hmac,
            Vec::new(),
        )))
    }

    async fn server_v3<S>(&self, mut client: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client_hello = read_tls_frame(&mut client).await?;
        let (hs_host, hs_port) = split_host_port(&self.handshake_server)?;
        let mut handshake = calibox_transport::net::connect((hs_host, hs_port)).await?;
        handshake.write_all(&client_hello).await?;

        if !verify_v3_client_hello(&client_hello, &self.password)? {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut handshake).await;
            bail!("shadow-tls v3 client hello HMAC mismatch; fallback completed");
        }

        let server_hello = read_tls_frame(&mut handshake).await?;
        client.write_all(&server_hello).await?;
        let Some(sr) = extract_server_random(&server_hello) else {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut handshake).await;
            bail!("shadow-tls v3 missing server random; fallback completed");
        };
        if self.strict_mode && !is_server_hello_tls13(&server_hello) {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut handshake).await;
            bail!("shadow-tls v3 TLS 1.3 required; fallback completed");
        }

        let mut hmac_write = hmac_new(&self.password)?;
        hmac_write.update(&sr);
        let write_key = kdf(&self.password, &sr);

        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut hs_read, mut hs_write) = tokio::io::split(handshake);

        let (initial_payload, hmac_verify) = loop {
            tokio::select! {
                res = read_tls_frame(&mut client_read) => {
                    let frame = res?;
                    if frame[0] == TLS_APP_DATA && frame.len() > TLS_HEADER_LEN + HMAC_V3_SIZE {
                        let tag = &frame[TLS_HEADER_LEN..TLS_HEADER_LEN + HMAC_V3_SIZE];
                        let body = &frame[TLS_HEADER_LEN + HMAC_V3_SIZE..];
                        let mut verify = hmac_new(&self.password)?;
                        verify.update(&sr);
                        verify.update(b"C");
                        verify.update(body);
                        let expected = verify.clone().finalize().into_bytes();
                        if &expected[..HMAC_V3_SIZE] == tag {
                            verify.update(tag);
                            break (body.to_vec(), verify);
                        }
                    }
                    hs_write.write_all(&frame).await?;
                }
                res = read_tls_frame(&mut hs_read) => {
                    let mut frame = res?;
                    if frame[0] == TLS_APP_DATA {
                        xor_slice(&mut frame[TLS_HEADER_LEN..], &write_key);
                        hmac_write.update(&frame[TLS_HEADER_LEN..]);
                        let tag = hmac_write.clone().finalize().into_bytes();
                        let new_len = (frame.len() - TLS_HEADER_LEN + HMAC_V3_SIZE) as u16;
                        frame[3..5].copy_from_slice(&new_len.to_be_bytes());
                        let mut out = Vec::with_capacity(frame.len() + HMAC_V3_SIZE);
                        out.extend_from_slice(&frame[..TLS_HEADER_LEN]);
                        out.extend_from_slice(&tag[..HMAC_V3_SIZE]);
                        out.extend_from_slice(&frame[TLS_HEADER_LEN..]);
                        client_write.write_all(&out).await?;
                    } else {
                        client_write.write_all(&frame).await?;
                    }
                }
            }
        };

        drop(hs_read);
        drop(hs_write);
        let client = client_read.unsplit(client_write);
        let mut hmac_add = hmac_new(&self.password)?;
        hmac_add.update(&sr);
        hmac_add.update(b"S");
        Ok(Box::new(VerifiedStream::new(
            client,
            hmac_add,
            hmac_verify,
            None,
            initial_payload,
        )))
    }
}

impl ShadowTlsConfig {
    /// Non-aborting, unsplit-safe ShadowTLS v2 server handshake.
    pub(crate) async fn server_v2_safe<S>(&self, mut client: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client_hello = read_tls_frame(&mut client).await?;
        let (hs_host, hs_port) = split_host_port(&self.handshake_server)?;
        let mut handshake = calibox_transport::net::connect((hs_host, hs_port)).await?;
        handshake.write_all(&client_hello).await?;

        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut hs_read, mut hs_write) = tokio::io::split(handshake);
        let mut hash_state = V2HashState::new(&self.password)?;
        let mut hs_buf = [0u8; 8192];
        let mut app_data_count = 0usize;

        let matched = loop {
            tokio::select! {
                res = hs_read.read(&mut hs_buf) => {
                    let n = res?;
                    if n == 0 {
                        bail!("shadow-tls v2 handshake server closed early");
                    }
                    client_write.write_all(&hs_buf[..n]).await?;
                    hash_state.update(&hs_buf[..n]);
                }
                res = read_tls_frame(&mut client_read) => {
                    let frame = res?;
                    if frame[0] == TLS_APP_DATA {
                        let payload = &frame[TLS_HEADER_LEN..];
                        if payload.len() >= HMAC_V2_SIZE && hash_state.matches(&payload[..HMAC_V2_SIZE]) {
                            break Some(payload[HMAC_V2_SIZE..].to_vec());
                        }
                        app_data_count += 1;
                    }
                    hs_write.write_all(&frame).await?;
                    if app_data_count > 2 {
                        break None;
                    }
                }
            }
        };

        if let Some(initial_data) = matched {
            drop(hs_read);
            drop(hs_write);
            let client = client_read.unsplit(client_write);
            Ok(Box::new(ShadowV2Stream::new(client, initial_data, None)))
        } else {
            let mut client = client_read.unsplit(client_write);
            let mut handshake = hs_read.unsplit(hs_write);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut handshake).await;
            bail!("shadow-tls v2 fallback completed")
        }
    }
}

// ============================================================================
// ShadowTLS v2 helpers & stream
// ============================================================================

struct HashReadStream<S> {
    inner: S,
    hmac: HmacSha1,
}

impl<S> HashReadStream<S> {
    fn new(inner: S, password: &str) -> Result<Self> {
        Ok(Self {
            inner,
            hmac: hmac_new(password)?,
        })
    }

    fn sum8(&self) -> [u8; HMAC_V2_SIZE] {
        let out = self.hmac.clone().finalize().into_bytes();
        let mut res = [0u8; HMAC_V2_SIZE];
        res.copy_from_slice(&out[..HMAC_V2_SIZE]);
        res
    }

    fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HashReadStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let filled = buf.filled();
        if filled.len() > before {
            this.hmac.update(&filled[before..]);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HashReadStream<S> {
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

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct V2HashState {
    hmac: HmacSha1,
    has_content: bool,
    previous: Option<[u8; HMAC_V2_SIZE]>,
}

impl V2HashState {
    fn new(password: &str) -> Result<Self> {
        Ok(Self {
            hmac: hmac_new(password)?,
            has_content: false,
            previous: None,
        })
    }

    fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.has_content {
            let out = self.hmac.clone().finalize().into_bytes();
            let mut prev = [0u8; HMAC_V2_SIZE];
            prev.copy_from_slice(&out[..HMAC_V2_SIZE]);
            self.previous = Some(prev);
        }
        self.hmac.update(data);
        self.has_content = true;
    }

    fn matches(&self, candidate: &[u8]) -> bool {
        if !self.has_content || candidate.len() != HMAC_V2_SIZE {
            return false;
        }
        let current = self.hmac.clone().finalize().into_bytes();
        if &current[..HMAC_V2_SIZE] == candidate {
            return true;
        }
        self.previous
            .is_some_and(|prev| prev.as_slice() == candidate)
    }
}

struct ShadowV2Stream<S> {
    inner: S,
    read_buf: Vec<u8>,
    read_pos: usize,
    header_buf: [u8; TLS_HEADER_LEN],
    header_pos: usize,
    record_remaining: usize,
    pending_prefix: Option<[u8; HMAC_V2_SIZE]>,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> ShadowV2Stream<S> {
    fn new(inner: S, initial_read: Vec<u8>, pending_prefix: Option<[u8; HMAC_V2_SIZE]>) -> Self {
        Self {
            inner,
            read_buf: initial_read,
            read_pos: 0,
            header_buf: [0; TLS_HEADER_LEN],
            header_pos: 0,
            record_remaining: 0,
            pending_prefix,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowV2Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.record_remaining > 0 {
                let to_read = this.record_remaining.min(buf.remaining());
                if to_read == 0 {
                    return Poll::Ready(Ok(()));
                }
                let mut tmp = [0u8; 8192];
                let max_read = to_read.min(tmp.len());
                let mut rbuf = ReadBuf::new(&mut tmp[..max_read]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rbuf))?;
                let n = rbuf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated shadow-tls v2 record",
                    )));
                }
                buf.put_slice(rbuf.filled());
                this.record_remaining -= n;
                return Poll::Ready(Ok(()));
            }
            while this.header_pos < TLS_HEADER_LEN {
                let mut rbuf = ReadBuf::new(&mut this.header_buf[this.header_pos..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rbuf))?;
                let n = rbuf.filled().len();
                if n == 0 {
                    if this.header_pos == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated shadow-tls v2 record header",
                    )));
                }
                this.header_pos += n;
            }
            this.header_pos = 0;
            if this.header_buf[0] != TLS_APP_DATA {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "shadow-tls v2 unexpected record type {}",
                        this.header_buf[0]
                    ),
                )));
            }
            this.record_remaining =
                usize::from(u16::from_be_bytes([this.header_buf[3], this.header_buf[4]]));
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowV2Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let prefix = this.pending_prefix.take();
        let max_payload = MAX_TLS_PLAINTEXT - prefix.map_or(0, |p| p.len());
        let take = buf.len().min(max_payload);
        let rec_len = take + prefix.map_or(0, |p| p.len());
        this.write_buf.clear();
        this.write_buf.reserve(TLS_HEADER_LEN + rec_len);
        this.write_buf
            .extend_from_slice(&[TLS_APP_DATA, 0x03, 0x03]);
        this.write_buf
            .extend_from_slice(&(rec_len as u16).to_be_bytes());
        if let Some(p) = prefix {
            this.write_buf.extend_from_slice(&p);
        }
        this.write_buf.extend_from_slice(&buf[..take]);
        this.write_pos = 0;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadow-tls v2 write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// ShadowTLS v3 verified stream & TLS handshake helpers
// ============================================================================

struct VerifiedStream<S> {
    inner: S,
    hmac_add: HmacSha1,
    hmac_verify: HmacSha1,
    hmac_ignore: Option<HmacSha1>,
    read_buf: Vec<u8>,
    read_pos: usize,
    frame_buf: Vec<u8>,
    frame_pos: usize,
    frame_target: usize,
    reading_header: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> VerifiedStream<S> {
    fn new(
        inner: S,
        hmac_add: HmacSha1,
        hmac_verify: HmacSha1,
        hmac_ignore: Option<HmacSha1>,
        initial_read: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            hmac_add,
            hmac_verify,
            hmac_ignore,
            read_buf: initial_read,
            read_pos: 0,
            frame_buf: vec![0u8; TLS_HEADER_LEN],
            frame_pos: 0,
            frame_target: TLS_HEADER_LEN,
            reading_header: true,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VerifiedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            while this.frame_pos < this.frame_target {
                let mut rbuf = ReadBuf::new(&mut this.frame_buf[this.frame_pos..this.frame_target]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rbuf))?;
                let n = rbuf.filled().len();
                if n == 0 {
                    if this.reading_header && this.frame_pos == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated shadow-tls v3 record",
                    )));
                }
                this.frame_pos += n;
            }
            if this.reading_header {
                let len = usize::from(u16::from_be_bytes([this.frame_buf[3], this.frame_buf[4]]));
                this.frame_buf.resize(TLS_HEADER_LEN + len, 0);
                this.frame_target = TLS_HEADER_LEN + len;
                this.reading_header = false;
                continue;
            }
            let frame = std::mem::replace(&mut this.frame_buf, vec![0u8; TLS_HEADER_LEN]);
            this.frame_pos = 0;
            this.frame_target = TLS_HEADER_LEN;
            this.reading_header = true;

            match frame[0] {
                TLS_ALERT => return Poll::Ready(Ok(())),
                TLS_APP_DATA => {
                    if let Some(ignore) = this.hmac_ignore.as_mut() {
                        if verify_v3_app_data(&frame, ignore, false) {
                            continue;
                        }
                        this.hmac_ignore = None;
                    }
                    if !verify_v3_app_data(&frame, &mut this.hmac_verify, true) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadow-tls v3 application data verification failed",
                        )));
                    }
                    this.read_buf = frame[TLS_HEADER_LEN + HMAC_V3_SIZE..].to_vec();
                    this.read_pos = 0;
                }
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("shadow-tls v3 unexpected TLS record type {other}"),
                    )));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VerifiedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_TLS_PLAINTEXT - HMAC_V3_SIZE);
        let chunk = &buf[..take];
        this.hmac_add.update(chunk);
        let digest = this.hmac_add.clone().finalize().into_bytes();
        let tag = &digest[..HMAC_V3_SIZE];
        this.hmac_add.update(tag);

        this.write_buf.clear();
        this.write_buf.reserve(TLS_HEADER_LEN + HMAC_V3_SIZE + take);
        this.write_buf
            .extend_from_slice(&[TLS_APP_DATA, 0x03, 0x03]);
        this.write_buf
            .extend_from_slice(&((HMAC_V3_SIZE + take) as u16).to_be_bytes());
        this.write_buf.extend_from_slice(tag);
        this.write_buf.extend_from_slice(chunk);
        this.write_pos = 0;

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadow-tls v3 write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn verify_v3_app_data(frame: &[u8], mac: &mut HmacSha1, update: bool) -> bool {
    if frame.len() < TLS_HEADER_LEN + HMAC_V3_SIZE
        || frame[0] != TLS_APP_DATA
        || frame[1] != 0x03
        || frame[2] != 0x03
    {
        return false;
    }
    let tag = &frame[TLS_HEADER_LEN..TLS_HEADER_LEN + HMAC_V3_SIZE];
    let body = &frame[TLS_HEADER_LEN + HMAC_V3_SIZE..];
    mac.update(body);
    let expected = mac.clone().finalize().into_bytes();
    if update {
        mac.update(&expected[..HMAC_V3_SIZE]);
    }
    &expected[..HMAC_V3_SIZE] == tag
}

fn build_v3_client_hello(host: &str, password: &str) -> Result<Vec<u8>> {
    let mut rng = rand::rng();
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut x25519_pub = [0u8; 32];
    rng.fill(&mut random);
    rng.fill(&mut session_id[..28]);
    session_id[28..].fill(0);
    rng.fill(&mut x25519_pub);

    let mut exts = Vec::new();
    // SNI (0x0000)
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
    exts.extend_from_slice(host.as_bytes());
    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // ec_point_formats (0x000b)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08,
        0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01,
    ]);
    // supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // key_share (0x0033): x25519 (0x001d), 32 bytes
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&x25519_pub);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&random);
    body.push(32);
    let sid_offset_in_body = body.len();
    body.extend_from_slice(&session_id);
    // Cipher suites: TLS 1.3 + TLS 1.2 fallbacks
    body.extend_from_slice(&[
        0x00, 0x0c, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2f, 0xc0, 0x2b, 0xcc, 0xa9,
    ]);
    // Compression methods: null
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake message: type(1) + len(3) + body
    let body_len = body.len();
    let mut handshake = Vec::with_capacity(4 + body_len);
    handshake.push(TLS_CLIENT_HELLO);
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    // Compute ShadowTLS v3 SessionID HMAC over the handshake message (with last 4 bytes of SessionID = 0).
    let hmac_idx = 4 + sid_offset_in_body + 28;
    let mut mac = hmac_new(password)?;
    mac.update(&handshake);
    let tag = mac.finalize().into_bytes();
    handshake[hmac_idx..hmac_idx + HMAC_V3_SIZE].copy_from_slice(&tag[..HMAC_V3_SIZE]);

    // Wrap in TLS record header
    let mut record = Vec::with_capacity(TLS_HEADER_LEN + handshake.len());
    record.extend_from_slice(&[TLS_HANDSHAKE, 0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    Ok(record)
}

fn verify_v3_client_hello(frame: &[u8], password: &str) -> Result<bool> {
    const SID_LEN_IDX: usize = TLS_HEADER_LEN + 1 + 3 + 2 + 32; // 43
    const HMAC_IDX: usize = SID_LEN_IDX + 1 + 32 - HMAC_V3_SIZE; // 72
    if frame.len() < SID_LEN_IDX + 1 + 32
        || frame[0] != TLS_HANDSHAKE
        || frame[TLS_HEADER_LEN] != TLS_CLIENT_HELLO
        || frame[SID_LEN_IDX] != 32
    {
        return Ok(false);
    }
    let mut mac = hmac_new(password)?;
    mac.update(&frame[TLS_HEADER_LEN..HMAC_IDX]);
    mac.update(&[0u8; HMAC_V3_SIZE]);
    mac.update(&frame[HMAC_IDX + HMAC_V3_SIZE..]);
    let expected = mac.finalize().into_bytes();
    Ok(expected[..HMAC_V3_SIZE] == frame[HMAC_IDX..HMAC_IDX + HMAC_V3_SIZE])
}

fn extract_server_random(frame: &[u8]) -> Option<[u8; 32]> {
    if frame.len() < 43 || frame[0] != TLS_HANDSHAKE || frame[TLS_HEADER_LEN] != TLS_SERVER_HELLO {
        return None;
    }
    let mut sr = [0u8; 32];
    sr.copy_from_slice(&frame[11..43]);
    Some(sr)
}

fn is_server_hello_tls13(frame: &[u8]) -> bool {
    // TLS record header(5) + handshake(4) + version(2) + random(32) = 43
    if frame.len() < 47 || frame[0] != TLS_HANDSHAKE || frame[TLS_HEADER_LEN] != TLS_SERVER_HELLO {
        return false;
    }
    let sid_len = usize::from(frame[43]);
    let mut i = 44 + sid_len + 2 + 1; // cipher_suite(2) + compression(1)
    if i + 2 > frame.len() {
        return false;
    }
    let ext_len = usize::from(u16::from_be_bytes([frame[i], frame[i + 1]]));
    i += 2;
    let end = (i + ext_len).min(frame.len());
    while i + 4 <= end {
        let ext_type = u16::from_be_bytes([frame[i], frame[i + 1]]);
        let len = usize::from(u16::from_be_bytes([frame[i + 2], frame[i + 3]]));
        i += 4;
        if i + len > end {
            break;
        }
        if ext_type == 0x002b && len == 2 && frame[i] == 0x03 && frame[i + 1] == 0x04 {
            return true;
        }
        i += len;
    }
    false
}

async fn read_tls_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; TLS_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut frame = vec![0u8; TLS_HEADER_LEN + len];
    frame[..TLS_HEADER_LEN].copy_from_slice(&header);
    if len > 0 {
        reader.read_exact(&mut frame[TLS_HEADER_LEN..]).await?;
    }
    Ok(frame)
}

fn hmac_new(password: &str) -> Result<HmacSha1> {
    HmacSha1::new_from_slice(password.as_bytes())
        .map_err(|_| anyhow!("invalid shadow-tls HMAC key"))
}

fn kdf(password: &str, server_random: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(server_random);
    hasher.finalize().into()
}

fn xor_slice(data: &mut [u8], key: &[u8]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
}

fn default_handshake_addr(host: &str) -> String {
    if host.contains(':') {
        host.to_owned()
    } else {
        format!("{host}:443")
    }
}

fn split_host_port(addr: &str) -> Result<(&str, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port_str) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("invalid shadow-tls handshake address"))?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid shadow-tls handshake port"))?;
        return Ok((host, port));
    }
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("shadow-tls handshake address must include port"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| anyhow!("invalid shadow-tls handshake port"))?;
    Ok((host, port))
}

fn flush_buf<S: AsyncWrite + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    pos: &mut usize,
) -> Poll<io::Result<()>> {
    while *pos < buf.len() {
        let n = ready!(Pin::new(&mut *inner).poll_write(cx, &buf[*pos..]))?;
        if n == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "shadow-tls flush write zero",
            )));
        }
        *pos += n;
    }
    buf.clear();
    *pos = 0;
    Poll::Ready(Ok(()))
}
