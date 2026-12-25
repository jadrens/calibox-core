use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use anyhow::{Result, bail, ensure};
use calibox_transport::{Handler, Stream};
use rand::Rng;
use shadowsocks::{
    context::SharedContext,
    crypto::CipherKind,
    relay::{
        Address,
        tcprelay::{
            ProxyServerStream,
            crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
        },
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    task::JoinSet,
    time::{Instant, timeout_at},
};

use crate::{Endpoint, SETUP_TIMEOUT, from_address, inbound_flow, plugin::ServerPlugin, uot};

const MAX_CONNECTIONS: usize = 1024;
const IDLE: Duration = Duration::from_secs(600);

fn aead_2022_header_len(method: CipherKind, stream_ty: StreamType) -> Option<usize> {
    if !method.is_aead_2022() {
        return None;
    }
    let salt_len = method.salt_len();
    let request_salt_len = match stream_ty {
        StreamType::Client => salt_len,
        StreamType::Server => 0,
    };
    Some(salt_len + 1 + 8 + request_salt_len + 2 + method.tag_len())
}

fn wrap_header_buffer(stream: Stream, method: CipherKind, stream_ty: StreamType) -> Stream {
    match aead_2022_header_len(method, stream_ty) {
        Some(required) => Box::new(HeaderBufferingStream::new(stream, required)),
        None => stream,
    }
}

enum HeaderBufferState {
    Accumulating { required: usize, buf: Vec<u8> },
    Draining { buf: Vec<u8>, pos: usize },
    Passthrough,
}

// shadowsocks 1.24's AEAD-2022 DecryptedReader::poll_read_header reads the fixed
// header in a single poll_read and returns HeaderTooShort on TCP fragmentation.
// Accumulate the first `required` bytes once, then pass through directly.
struct HeaderBufferingStream<S> {
    inner: S,
    state: HeaderBufferState,
}

impl<S> HeaderBufferingStream<S> {
    fn new(inner: S, required: usize) -> Self {
        let state = if required == 0 {
            HeaderBufferState::Passthrough
        } else {
            HeaderBufferState::Accumulating {
                required,
                buf: Vec::with_capacity(required),
            }
        };
        Self { inner, state }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HeaderBufferingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &mut this.state {
            HeaderBufferState::Passthrough => Pin::new(&mut this.inner).poll_read(cx, out),
            HeaderBufferState::Draining { buf, pos } => {
                let avail = &buf[*pos..];
                let n = avail.len().min(out.remaining());
                out.put_slice(&avail[..n]);
                *pos += n;
                if *pos == buf.len() {
                    this.state = HeaderBufferState::Passthrough;
                }
                Poll::Ready(Ok(()))
            }
            HeaderBufferState::Accumulating { required, buf } => {
                let required = *required;
                while buf.len() < required {
                    let start = buf.len();
                    buf.resize(required, 0);
                    let mut tmp = ReadBuf::new(&mut buf[start..required]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => {
                            buf.truncate(start);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(err)) => {
                            buf.truncate(start);
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            buf.truncate(start + n);
                            if n == 0 {
                                break;
                            }
                        }
                    }
                }
                if buf.is_empty() {
                    this.state = HeaderBufferState::Passthrough;
                    return Poll::Ready(Ok(()));
                }
                let n = buf.len().min(out.remaining());
                out.put_slice(&buf[..n]);
                if n == buf.len() {
                    this.state = HeaderBufferState::Passthrough;
                } else {
                    let buf = std::mem::take(buf);
                    this.state = HeaderBufferState::Draining { buf, pos: n };
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeaderBufferingStream<S> {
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

pub(super) enum SsListener {
    Tcp(TcpListener),
    Adtp(calibox_adtp::Listener),
}

async fn handle_server_stream(
    transport: Stream,
    source: std::net::SocketAddr,
    name: String,
    endpoint: Arc<Endpoint>,
    udp_enabled: bool,
    handler: Arc<dyn Handler>,
    deadline: Instant,
) -> Result<()> {
    if let Some((custom_kind, master_key)) = endpoint.custom_cipher {
        let (client, target) = timeout_at(
            deadline,
            crate::custom_cipher::CustomTcpStream::accept_server(
                transport,
                endpoint.context.clone(),
                custom_kind,
                master_key,
            ),
        )
        .await??;
        let target = from_address(&target);
        if let Some(uot_version) = uot::magic_version(&target) {
            ensure!(udp_enabled, "Shadowsocks UDP disabled");
            return uot::serve_stream(client, uot_version, &name, source, handler).await;
        }
        let flow = inbound_flow(&name, source, target)?;
        let (upstream, close) = timeout_at(deadline, handler.open_tcp(flow)).await??;
        let max_chunk = client.max_chunk();
        return close
            .run_until_cancelled(relay(client, max_chunk, upstream))
            .await
            .unwrap_or(Ok(()));
    }
    let method = endpoint.config.method();
    let transport = wrap_header_buffer(transport, method, StreamType::Server);
    let mut client = ProxyServerStream::from_stream(
        endpoint.context.clone(),
        transport,
        method,
        endpoint.config.key(),
    );
    let target = from_address(&timeout_at(deadline, client.handshake()).await??);
    if let Some(uot_version) = uot::magic_version(&target) {
        ensure!(udp_enabled, "Shadowsocks UDP disabled");
        return uot::serve_stream(client, uot_version, &name, source, handler).await;
    }
    let flow = inbound_flow(&name, source, target)?;
    let (upstream, close) = timeout_at(deadline, handler.open_tcp(flow)).await??;
    let server_stream = ServerStream::new(client, method);
    let max_chunk = server_stream.max_chunk;
    close
        .run_until_cancelled(relay(server_stream, max_chunk, upstream))
        .await
        .unwrap_or(Ok(()))
}

pub(super) async fn serve(
    listener: SsListener,
    name: &str,
    endpoint: Arc<Endpoint>,
    plugin: ServerPlugin,
    udp_enabled: bool,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    match listener {
        SsListener::Tcp(listener) => {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    accepted = calibox_transport::net::accept(&listener), if tasks.len() < MAX_CONNECTIONS => {
                        let (socket, source) = accepted?;
                        let endpoint = endpoint.clone();
                        let plugin = plugin.clone();
                        let handler = calibox_transport::Tagged::accepted(&handler, &socket);
                        let name = name.to_owned();
                        tasks.spawn(async move {
                            let deadline = Instant::now() + SETUP_TIMEOUT;
                            let transport = timeout_at(deadline, plugin.accept(socket)).await??;
                            handle_server_stream(
                                transport,
                                source,
                                name,
                                endpoint,
                                udp_enabled,
                                handler,
                                deadline,
                            )
                            .await
                        });
                    }
                }
            }
        }
        SsListener::Adtp(listener) => {
            let mut tasks = JoinSet::new();
            let mut conn_tasks = JoinSet::new();
            let (stream_tx, mut stream_rx) =
                tokio::sync::mpsc::channel::<(calibox_adtp::AdtpStream, std::net::SocketAddr)>(256);
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
                    accepted = listener.accept() => {
                        let conn = accepted?;
                        let peer = conn.peer_addr();
                        if udp_enabled {
                            let dgram_conn = conn.clone();
                            let dgram_ep = endpoint.clone();
                            let dgram_handler = handler.clone();
                            let dgram_name = name.to_owned();
                            conn_tasks.spawn(async move {
                                crate::udp::serve_adtp(
                                    dgram_conn,
                                    peer,
                                    dgram_name,
                                    dgram_ep,
                                    dgram_handler,
                                )
                                .await;
                            });
                        }
                        let tx = stream_tx.clone();
                        conn_tasks.spawn(async move {
                            loop {
                                match conn.accept_stream().await {
                                    Ok(stream) => {
                                        if tx.send((stream, peer)).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(error) => {
                                        tracing::debug!(%error, %peer, "SS ADTP connection closed");
                                        break;
                                    }
                                }
                            }
                        });
                    }
                    Some((stream, source)) = stream_rx.recv(), if tasks.len() < MAX_CONNECTIONS => {
                        let endpoint = endpoint.clone();
                        let handler = handler.clone();
                        let name = name.to_owned();
                        tasks.spawn(async move {
                            let deadline = Instant::now() + SETUP_TIMEOUT;
                            handle_server_stream(
                                Box::new(stream),
                                source,
                                name,
                                endpoint,
                                udp_enabled,
                                handler,
                                deadline,
                            )
                            .await
                        });
                    }
                }
            }
        }
    }
}

fn max_write_chunk(method: CipherKind) -> usize {
    if method.is_aead_2022() {
        65535
    } else if method.is_aead() {
        16383
    } else {
        usize::MAX
    }
}

// shadowsocks's EncryptedWriter caches the plaintext length implicitly via ciphertext length
// while in `Writing` state and returns `Ok(buf.len())` on completion. If `AsyncWrite` caller
// tops up `buf` after `Poll::Pending` (as `tokio::io::copy_bidirectional`'s CopyBuffer does),
// returning `buf.len()` drops `new_len - old_len` bytes. Pinning the in-flight slice length
// guarantees the second poll presents the exact same byte count.
fn poll_write_pinned<F>(
    in_flight: &mut Option<usize>,
    max_chunk: usize,
    buf: &[u8],
    write_fn: F,
) -> Poll<io::Result<usize>>
where
    F: FnOnce(&[u8]) -> Poll<io::Result<usize>>,
{
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let n = match *in_flight {
        Some(prev) => {
            if buf.len() < prev {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Shadowsocks AsyncWrite retry buffer shrank",
                )));
            }
            prev
        }
        None => buf.len().min(max_chunk),
    };
    match write_fn(&buf[..n]) {
        Poll::Pending => {
            *in_flight = Some(n);
            Poll::Pending
        }
        Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
            // EncryptedWriter remains in `Writing` state on EINTR; keep the in-flight
            // slice length pinned so retries (e.g. CopyBuffer's EINTR loop) do not
            // report a larger topped-up length and drop trailing bytes.
            *in_flight = Some(n);
            Poll::Ready(Err(err))
        }
        Poll::Ready(res) => {
            *in_flight = None;
            Poll::Ready(res)
        }
    }
}

struct ServerStream {
    stream: ProxyServerStream<Stream>,
    in_flight: Option<usize>,
    max_chunk: usize,
}

impl ServerStream {
    fn new(stream: ProxyServerStream<Stream>, method: CipherKind) -> Self {
        Self {
            stream,
            in_flight: None,
            max_chunk: max_write_chunk(method),
        }
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let max_chunk = this.max_chunk;
        let stream = &mut this.stream;
        poll_write_pinned(&mut this.in_flight, max_chunk, buf, |slice| {
            Pin::new(&mut *stream).poll_write(cx, slice)
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct ActivityStream<S> {
    inner: S,
    seq: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        if res.is_ok() && buf.filled().len() > before {
            self.seq.fetch_add(1, Ordering::Relaxed);
        }
        Poll::Ready(res)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = ready!(Pin::new(&mut self.inner).poll_write(cx, buf));
        if let Ok(n) = res
            && n > 0
        {
            self.seq.fetch_add(1, Ordering::Relaxed);
        }
        Poll::Ready(res)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// One idle timer for both directions without per-chunk timer mutations or BiLock splits.
async fn relay<C: AsyncRead + AsyncWrite + Unpin>(
    client: C,
    max_chunk: usize,
    upstream: Stream,
) -> Result<()> {
    // Match CopyBuffer capacity to the cipher's max write chunk so full reads
    // do not split into a max-size chunk plus a 1-byte tail chunk (e.g. 65536 -> 65535 + 1).
    let buf_size = match max_chunk {
        65535 => 65535,
        16383 => 16383 * 4,
        _ => 65536,
    };
    let activity = Arc::new(AtomicU64::new(0));
    let mut tracked_client = ActivityStream {
        inner: client,
        seq: activity.clone(),
    };
    let mut tracked_upstream = ActivityStream {
        inner: upstream,
        seq: activity.clone(),
    };
    let check_period = Duration::from_secs(30);
    let max_idle_ticks = (IDLE.as_secs() / check_period.as_secs()).max(1);
    let idle = async {
        let mut tick = tokio::time::interval(check_period);
        tick.tick().await;
        let mut last = activity.load(Ordering::Relaxed);
        let mut idle_ticks = 0u64;
        loop {
            tick.tick().await;
            let current = activity.load(Ordering::Relaxed);
            if current != last {
                last = current;
                idle_ticks = 0;
            } else {
                idle_ticks += 1;
                if idle_ticks >= max_idle_ticks {
                    bail!("Shadowsocks TCP idle timeout");
                }
            }
        }
    };
    tokio::select! {
        result = tokio::io::copy_bidirectional_with_sizes(&mut tracked_client, &mut tracked_upstream, buf_size, buf_size) => {
            result?;
            Ok(())
        }
        result = idle => result,
    }
}

pub(super) async fn connect(endpoint: &Endpoint, target: Address) -> Result<Stream> {
    let config = &endpoint.config;
    let addr = config.addr();
    let mut early = None;
    let socket: Stream = if endpoint.adtp.is_some() {
        ensure!(
            endpoint.dialer.is_none(),
            "Shadowsocks over ADTP does not support dialer-proxy"
        );
        let stream = endpoint
            .open_adtp_stream()
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing ADTP outbound pool"))?;
        early = Some(stream.early_gate());
        Box::new(stream)
    } else {
        endpoint
            .client_plugin
            .dial(
                addr.host().as_str(),
                addr.port(),
                endpoint.tfo,
                endpoint.dialer.as_ref(),
                endpoint.resolver.as_deref(),
                &endpoint.bind,
            )
            .await?
    };
    if let Some((custom_kind, master_key)) = endpoint.custom_cipher {
        let client = crate::custom_cipher::CustomTcpStream::connect_client(
            socket,
            endpoint.context.clone(),
            custom_kind,
            master_key,
            target,
        )
        .await?;
        return Ok(watch_early(client, early));
    }
    let socket = wrap_header_buffer(socket, config.method(), StreamType::Client);
    let stream = CryptoStream::from_stream_with_identity(
        &endpoint.context,
        socket,
        StreamType::Client,
        config.method(),
        config.key(),
        config.identity_keys(),
        None,
    );
    let mut client = ClientStream {
        stream,
        context: endpoint.context.clone(),
        in_flight: None,
        max_chunk: max_write_chunk(config.method()),
        salt_verified: !config.method().is_aead_2022(),
    };

    // Send the destination before returning, including for server-first protocols.
    // SIP022 requires nonzero padding when the first chunk carries no application data.
    let mut header = Vec::with_capacity(target.serialized_len() + 2);
    target.write_to_buf(&mut header);
    if config.method().is_aead_2022() {
        let mut rng = rand::rng();
        let len: u16 = rng.random_range(1..=900);
        header.extend_from_slice(&len.to_be_bytes());
        let start = header.len();
        header.resize(start + usize::from(len), 0);
        rng.fill(&mut header[start..]);
    }
    client.write_all(&header).await?;
    client.flush().await?;
    Ok(watch_early(client, early))
}

fn watch_early<S>(stream: S, gate: Option<calibox_adtp::EarlyGate>) -> Stream
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    match gate {
        Some(gate) => Box::new(gate.watch(stream)),
        None => Box::new(stream),
    }
}

struct ClientStream {
    stream: CryptoStream<Stream>,
    context: SharedContext,
    in_flight: Option<usize>,
    max_chunk: usize,
    salt_verified: bool,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let start = buf.filled().len();
        ready!(Pin::new(&mut this.stream).poll_read_decrypted(cx, &this.context, buf))
            .map_err(io::Error::from)?;
        if !this.salt_verified
            && let Some(received) = this.stream.received_request_nonce()
        {
            if received != this.stream.sent_nonce() {
                buf.set_filled(start);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS2022 response salt mismatch",
                )));
            }
            this.salt_verified = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let max_chunk = this.max_chunk;
        let stream = &mut this.stream;
        poll_write_pinned(&mut this.in_flight, max_chunk, buf, |slice| {
            Pin::new(&mut *stream)
                .poll_write_encrypted(cx, slice)
                .map_err(Into::into)
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks::context::Context as SsContext;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    struct FragmentedStream<S> {
        inner: S,
        max_chunk: usize,
        yield_next: bool,
    }

    impl<S> FragmentedStream<S> {
        fn new(inner: S, max_chunk: usize) -> Self {
            Self {
                inner,
                max_chunk,
                yield_next: false,
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for FragmentedStream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.yield_next {
                this.yield_next = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let limit = buf.remaining().min(this.max_chunk);
            if limit == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut slice = vec![0u8; limit];
            let mut tmp = ReadBuf::new(&mut slice);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut tmp))?;
            let filled = tmp.filled();
            if !filled.is_empty() {
                buf.put_slice(filled);
                this.yield_next = true;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedStream<S> {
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

    #[tokio::test]
    async fn ss2022_header_buffering_handles_1byte_fragmented_handshake_and_data() {
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, StreamType::Server),
            Some(43)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, StreamType::Client),
            Some(59)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_256_GCM, StreamType::Server),
            Some(59)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_256_GCM, StreamType::Client),
            Some(91)
        );
        assert_eq!(
            aead_2022_header_len(
                CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                StreamType::Server
            ),
            Some(59)
        );
        assert_eq!(
            aead_2022_header_len(
                CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                StreamType::Client
            ),
            Some(91)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AES_128_GCM, StreamType::Server),
            None
        );

        let cases = [
            (CipherKind::AEAD2022_BLAKE3_AES_128_GCM, vec![0x11u8; 16]),
            (CipherKind::AEAD2022_BLAKE3_AES_256_GCM, vec![0x22u8; 32]),
            (
                CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                vec![0x33u8; 32],
            ),
        ];

        for (method, key) in cases {
            let client_ctx =
                SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let server_ctx =
                SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
            let (c_duplex, s_duplex) = tokio::io::duplex(64 * 1024);
            let c_stream = wrap_header_buffer(
                Box::new(FragmentedStream::new(c_duplex, 1)),
                method,
                StreamType::Client,
            );
            let s_stream = wrap_header_buffer(
                Box::new(FragmentedStream::new(s_duplex, 1)),
                method,
                StreamType::Server,
            );

            let expected_target = Address::DomainNameAddress("example.com".into(), 443);
            let server_target = expected_target.clone();
            let server_key = key.clone();
            let server_task = tokio::spawn(async move {
                let mut server =
                    ProxyServerStream::from_stream(server_ctx, s_stream, method, &server_key);
                let got_target = server.handshake().await.unwrap();
                assert_eq!(got_target, server_target);
                let mut req = [0u8; 16];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"ping-from-client");
                server.write_all(b"pong-from-server").await.unwrap();
                server.flush().await.unwrap();
                server.shutdown().await.unwrap();
            });

            let mut client = ClientStream {
                stream: CryptoStream::from_stream(
                    &client_ctx,
                    c_stream,
                    StreamType::Client,
                    method,
                    &key,
                ),
                context: client_ctx.clone(),
                in_flight: None,
                max_chunk: max_write_chunk(method),
                salt_verified: false,
            };
            let mut header = Vec::new();
            expected_target.write_to_buf(&mut header);
            let pad_len: u16 = 32;
            header.extend_from_slice(&pad_len.to_be_bytes());
            header.extend_from_slice(&[0x55u8; 32]);
            client.write_all(&header).await.unwrap();
            client.write_all(b"ping-from-client").await.unwrap();
            client.flush().await.unwrap();

            let mut resp = [0u8; 16];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong-from-server");
            assert!(client.salt_verified);
            server_task.await.unwrap();
        }
    }

    struct BackpressureDuplex {
        reader: tokio::io::DuplexStream,
        writer: tokio::io::DuplexStream,
        stalled_once: bool,
    }

    impl AsyncRead for BackpressureDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reader).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for BackpressureDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.stalled_once {
                self.stalled_once = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Pin::new(&mut self.writer).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn ss2022_pinned_write_preserves_bytes_across_backpressure_topup() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x42u8; 16];
        let ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let (c_read, _c_unused) = tokio::io::duplex(128 * 1024);
        let (s_tx, s_rx) = tokio::io::duplex(256 * 1024);

        let wrapped: Stream = Box::new(BackpressureDuplex {
            reader: c_read,
            writer: s_tx,
            stalled_once: false,
        });
        let mut client = ClientStream {
            stream: CryptoStream::from_stream(&ctx, wrapped, StreamType::Client, method, &key),
            context: ctx.clone(),
            in_flight: None,
            max_chunk: max_write_chunk(method),
            salt_verified: false,
        };

        let mut payload = vec![0u8; 65535];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) & 0xff) as u8;
        }

        let server_task = tokio::spawn(async move {
            let mut server = CryptoStream::from_stream(
                &ctx,
                Box::new(s_rx) as Stream,
                StreamType::Server,
                method,
                &key,
            );
            let mut received = Vec::new();
            let mut buf = [0u8; 16384];
            loop {
                let mut rbuf = ReadBuf::new(&mut buf);
                std::future::poll_fn(|cx| {
                    Pin::new(&mut server)
                        .poll_read_decrypted(cx, &ctx, &mut rbuf)
                        .map_err(io::Error::from)
                })
                .await
                .unwrap();
                if rbuf.filled().is_empty() {
                    break;
                }
                received.extend_from_slice(rbuf.filled());
            }
            received
        });

        // Simulate CopyBuffer: first poll presents L1 = 24575 (hits Pending),
        // retry poll presents topped-up L2 = 65535.
        let mut pos = 0usize;
        let l1 = 24575usize;
        let first = std::future::poll_fn(|cx| {
            match Pin::new(&mut client).poll_write(cx, &payload[pos..pos + l1]) {
                Poll::Pending => Poll::Ready(None),
                Poll::Ready(res) => Poll::Ready(Some(res)),
            }
        })
        .await;
        assert!(first.is_none());

        while pos < payload.len() {
            let written =
                std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &payload[pos..]))
                    .await
                    .unwrap();
            assert!(written > 0);
            pos += written;
        }
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        let received = server_task.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }

    struct InterruptedDuplex {
        reader: tokio::io::DuplexStream,
        writer: tokio::io::DuplexStream,
        interrupted_once: bool,
    }

    impl AsyncRead for InterruptedDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reader).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for InterruptedDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
            }
            Pin::new(&mut self.writer).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn ss2022_pinned_write_preserves_bytes_across_eintr_topup() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x42u8; 16];
        let ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let (c_read, _c_unused) = tokio::io::duplex(128 * 1024);
        let (s_tx, s_rx) = tokio::io::duplex(256 * 1024);

        let wrapped: Stream = Box::new(InterruptedDuplex {
            reader: c_read,
            writer: s_tx,
            interrupted_once: false,
        });
        let mut client = ClientStream {
            stream: CryptoStream::from_stream(&ctx, wrapped, StreamType::Client, method, &key),
            context: ctx.clone(),
            in_flight: None,
            max_chunk: max_write_chunk(method),
            salt_verified: false,
        };

        let mut payload = vec![0u8; 65535];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(17) & 0xff) as u8;
        }

        let server_task = tokio::spawn(async move {
            let mut server = CryptoStream::from_stream(
                &ctx,
                Box::new(s_rx) as Stream,
                StreamType::Server,
                method,
                &key,
            );
            let mut received = Vec::new();
            let mut buf = [0u8; 16384];
            loop {
                let mut rbuf = ReadBuf::new(&mut buf);
                std::future::poll_fn(|cx| {
                    Pin::new(&mut server)
                        .poll_read_decrypted(cx, &ctx, &mut rbuf)
                        .map_err(io::Error::from)
                })
                .await
                .unwrap();
                if rbuf.filled().is_empty() {
                    break;
                }
                received.extend_from_slice(rbuf.filled());
            }
            received
        });

        let mut pos = 0usize;
        let l1 = 24575usize;
        let first = std::future::poll_fn(|cx| {
            Pin::new(&mut client).poll_write(cx, &payload[pos..pos + l1])
        })
        .await
        .unwrap_err();
        assert_eq!(first.kind(), io::ErrorKind::Interrupted);

        while pos < payload.len() {
            let written =
                std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &payload[pos..]))
                    .await
                    .unwrap();
            assert!(written > 0);
            pos += written;
        }
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        let received = server_task.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn ss2022_half_close_slow_read_512k_completes() {
        use tokio::net::TcpStream;

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x5au8; 16];
        let client_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let server_ctx =
            SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
        let request = b"GET /512k HTTP/1.1\r\nHost: example.test\r\nRange: bytes=0-524287\r\n\r\n";
        let expected: Vec<u8> = (0..524_288usize)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let expected_for_target = expected.clone();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            sock.read_to_end(&mut req_buf).await.unwrap();
            assert_eq!(req_buf, request);
            sock.write_all(&expected_for_target).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss_addr = ss_listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (socket, _) = ss_listener.accept().await.unwrap();
            let mut client = ProxyServerStream::from_stream(
                server_ctx,
                Box::new(socket) as Stream,
                method,
                &key,
            );
            let target = client.handshake().await.unwrap();
            assert_eq!(target, Address::SocketAddress(target_addr));
            let upstream = TcpStream::connect(target_addr).await.unwrap();
            let server_stream = ServerStream::new(client, method);
            let max_chunk = server_stream.max_chunk;
            relay(server_stream, max_chunk, Box::new(upstream))
                .await
                .unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut app_peer, _) = proxy_listener.accept().await.unwrap();
            let socket = TcpStream::connect(ss_addr).await.unwrap();
            let mut ss_client = ClientStream {
                stream: CryptoStream::from_stream(
                    &client_ctx,
                    Box::new(socket) as Stream,
                    StreamType::Client,
                    method,
                    &key,
                ),
                context: client_ctx.clone(),
                in_flight: None,
                max_chunk: max_write_chunk(method),
                salt_verified: false,
            };
            let mut header = Vec::new();
            Address::SocketAddress(target_addr).write_to_buf(&mut header);
            let pad_len: u16 = 64;
            header.extend_from_slice(&pad_len.to_be_bytes());
            header.extend_from_slice(&[0xabu8; 64]);
            ss_client.write_all(&header).await.unwrap();
            ss_client.flush().await.unwrap();
            tokio::io::copy_bidirectional_with_sizes(&mut app_peer, &mut ss_client, 65536, 65536)
                .await
                .unwrap();
        });

        let mut app = TcpStream::connect(proxy_addr).await.unwrap();
        app.write_all(request).await.unwrap();
        app.shutdown().await.unwrap();

        let mut received = Vec::with_capacity(expected.len());
        let mut chunk = [0u8; 4096];
        timeout(Duration::from_secs(15), async {
            loop {
                let n = app.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        })
        .await
        .expect("SS2022 half-close slow-read stalled");

        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);

        timeout(Duration::from_secs(5), async {
            target_task.await.unwrap();
            server_task.await.unwrap();
            proxy_task.await.unwrap();
        })
        .await
        .expect("relay tasks did not finish cleanly");
    }
}
