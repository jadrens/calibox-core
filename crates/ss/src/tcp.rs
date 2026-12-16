use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use anyhow::{Result, bail, ensure};
use calibox_transport::{Handler, Stream};
use rand::Rng;
use shadowsocks::{
    context::SharedContext,
    relay::{
        Address,
        tcprelay::{
            ProxyServerStream,
            crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
        },
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    sync::Notify,
    task::JoinSet,
    time::timeout,
};

use crate::{Endpoint, SETUP_TIMEOUT, inbound_flow, plugin::ServerPlugin, uot};

const MAX_CONNECTIONS: usize = 1024;
const IDLE: Duration = Duration::from_secs(600);

pub(super) async fn serve(
    listener: TcpListener,
    name: &str,
    endpoint: Arc<Endpoint>,
    plugin: ServerPlugin,
    udp_enabled: bool,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = calibox_transport::net::accept(&listener), if tasks.len() < MAX_CONNECTIONS => {
                let (socket, source) = accepted?;
                let endpoint = endpoint.clone();
                let plugin = plugin.clone();
                let handler = handler.clone();
                let name = name.to_owned();
                tasks.spawn(async move {
                    let transport = timeout(SETUP_TIMEOUT, plugin.accept(socket)).await??;
                    let mut client = ProxyServerStream::from_stream(
                        endpoint.context.clone(),
                        transport,
                        endpoint.config.method(),
                        endpoint.config.key(),
                    );
                    let target = timeout(SETUP_TIMEOUT, client.handshake()).await??;
                    if let Some(uot_version) = uot::magic_version(&target) {
                        ensure!(udp_enabled, "Shadowsocks UDP disabled");
                        return uot::serve_stream(client, uot_version, &name, source, handler).await;
                    }
                    let flow = inbound_flow(&name, source, &target)?;
                    let (upstream, close) = timeout(SETUP_TIMEOUT, handler.open_tcp(flow)).await??;
                    close.run_until_cancelled(relay(client, upstream)).await.unwrap_or(Ok(()))
                });
            }
        }
    }
}

// One idle timer for both directions. Half-close only the finished direction.
async fn relay(client: ProxyServerStream<Stream>, upstream: Stream) -> Result<()> {
    let (client_read, client_write) = tokio::io::split(client);
    let (up_read, up_write) = tokio::io::split(upstream);
    let activity = Notify::new();
    let copy = async {
        tokio::try_join!(
            pump(client_read, up_write, &activity),
            pump(up_read, client_write, &activity),
        )?;
        Ok(())
    };
    let idle = async {
        while timeout(IDLE, activity.notified()).await.is_ok() {}
        bail!("Shadowsocks TCP idle timeout")
    };
    tokio::select! {
        result = copy => result,
        result = idle => result,
    }
}

async fn pump(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    activity: &Notify,
) -> io::Result<()> {
    let mut buf = vec![0; 8192];
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            return output.shutdown().await;
        }
        output.write_all(&buf[..n]).await?;
        output.flush().await?;
        activity.notify_one();
    }
}

pub(super) async fn connect(endpoint: &Endpoint, target: Address) -> Result<Stream> {
    let config = &endpoint.config;
    let addr = config.addr();
    let socket = endpoint
        .client_plugin
        .dial(
            addr.host().as_str(),
            addr.port(),
            endpoint.tfo,
            endpoint.dialer.as_ref(),
        )
        .await?;
    let stream = CryptoStream::from_stream(
        &endpoint.context,
        socket,
        StreamType::Client,
        config.method(),
        config.key(),
    );
    let mut client = ClientStream {
        stream,
        context: endpoint.context.clone(),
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
    Ok(Box::new(client))
}

struct ClientStream {
    stream: CryptoStream<Stream>,
    context: SharedContext,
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
        if this.stream.method().is_aead_2022()
            && buf.filled().len() > start
            && this.stream.received_request_nonce() != Some(this.stream.sent_nonce())
        {
            buf.set_filled(start);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS2022 response salt mismatch",
            )));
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
        Pin::new(&mut self.stream)
            .poll_write_encrypted(cx, buf)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx).map_err(Into::into)
    }
}
