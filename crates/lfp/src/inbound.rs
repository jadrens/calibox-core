use crate::{
    HANDSHAKE, MTU, UNSENT_LIMIT,
    config::InboundConfig,
    frame::{self, Addons, Id, Kind, Reader},
    gateway::{Attached, Gateway},
    link::{self, Out, Queue},
};
use anyhow::{Context, Result, bail};
use bytes::BytesMut;
use calibox_adtp::AdtpPerf;
use calibox_dirtls::carrier::{self, Accepted, OnAccepted};
use calibox_link::Listener;
use calibox_transport::{CancellationToken, Stream};
use ipnet::IpNet;
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWriteExt},
    time::timeout,
};

/// A client with open connections is never silent for so long.
const SILENCE: Duration = Duration::from_secs(360);

pub struct Server {
    carrier: carrier::Server,
    users: HashSet<Id>,
    pool: Vec<IpNet>,
    allow_private: bool,
}

struct Shared {
    gateway: Arc<Gateway>,
    users: HashSet<Id>,
    allow_private: bool,
}

impl Server {
    pub fn new(name: &str, config: InboundConfig, adtp_perf: Option<AdtpPerf>) -> Result<Self> {
        config.check()?;
        Ok(Self {
            carrier: carrier::Server::new(name, config.transport, Some(UNSENT_LIMIT), adtp_perf)?,
            users: config.users.iter().map(|u| u.uuid.into_bytes()).collect(),
            pool: config.pool,
            allow_private: config.allow_private,
        })
    }

    /// Returns the future that serves the clients. Dropping it ends their connections.
    pub async fn start(
        self,
        address: SocketAddr,
        interface: Option<&str>,
    ) -> Result<impl Future<Output = Result<()>> + Send + 'static + use<>> {
        let listener: Listener = self.carrier.bind(address, interface).await?;
        let shared = Arc::new(Shared {
            gateway: Gateway::get(&self.pool)?,
            users: self.users,
            allow_private: self.allow_private,
        });
        let carrier = self.carrier;
        Ok(async move {
            let stopped = CancellationToken::new();
            let _guard = stopped.clone().drop_guard();
            let on_accepted: OnAccepted = Arc::new(move |accepted| {
                let (shared, stopped) = (shared.clone(), stopped.clone());
                Box::pin(async move {
                    let served = stopped.run_until_cancelled(serve(&shared, accepted));
                    served.await.unwrap_or(Ok(()))
                })
            });
            carrier.serve(listener, on_accepted).await
        })
    }
}

async fn reject(mut stream: Stream, reason: u64) -> Result<()> {
    let addons = Addons {
        reason: Some(reason),
        ..Default::default()
    };
    let mut buf = BytesMut::new();
    frame::put(&mut buf, Kind::Reject, &addons);
    stream.write_all(&buf).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn serve(shared: &Shared, accepted: Accepted) -> Result<()> {
    let Accepted {
        stream,
        source,
        fallback,
    } = accepted;
    let mut reader = Reader::new(stream);
    let first = match timeout(HANDSHAKE, reader.peek()).await {
        Ok(Ok(head)) => match head.kind {
            Kind::Open(user) => Some((user, head.addons.session)),
            _ => None,
        },
        _ => None,
    };
    let known = first.filter(|(user, _)| shared.users.contains(user));
    let Some((user, session)) = known else {
        let (stream, initial) = reader.into_parts();
        if let Some(fallback) = fallback
            && !initial.is_empty()
        {
            return fallback.relay(stream, &initial).await;
        }
        if first.is_some() {
            reject(stream, frame::UNKNOWN_USER).await?;
            bail!("{source}: unknown user");
        }
        bail!("{source}: not an LFP client");
    };
    reader.buffered()?;

    let (queue, packets) = link::queue();
    let session = session.unwrap_or_else(rand::random);
    let Some(attached) = shared.gateway.attach((user, session), queue.clone()) else {
        reject(reader.into_parts().0, frame::NO_ADDRESS).await?;
        bail!("pool has no free address");
    };
    let welcome = Addons {
        mtu: Some(MTU),
        ipv6: shared.gateway.has_ipv6(),
        ..Default::default()
    };
    let _ = queue.try_send(Out::Frame(Kind::Control, welcome));
    let (stream, buf) = reader.into_parts();
    let (read, write) = tokio::io::split(stream);
    let mut reader = Reader::with_data(read, buf);
    let closed = tokio::select! {
        result = receive(&mut reader, &attached, &queue, shared.allow_private) => result,
        result = link::write(write, packets) => result.and(Err(anyhow::anyhow!("nothing to send"))),
        () = attached.replaced() => return Ok(()),
    };
    if closed.is_ok() {
        attached.close();
    }
    closed
}

/// Returns `Ok` once the client closes the tunnel.
async fn receive(
    reader: &mut Reader<impl AsyncRead + Unpin>,
    attached: &Attached,
    queue: &Queue,
    allow_private: bool,
) -> Result<()> {
    loop {
        let next = timeout(SILENCE, reader.next()).await;
        let (head, mut packet) = next.context("the client is silent")??;
        match head.kind {
            Kind::Data => attached.send(&mut packet, allow_private).await,
            Kind::Control => {
                if head.addons.ping.is_some() {
                    let pong = Addons {
                        pong: head.addons.ping,
                        ..Default::default()
                    };
                    let _ = queue.try_send(Out::Frame(Kind::Control, pong));
                }
            }
            Kind::Close => return Ok(()),
            Kind::Open(_) | Kind::Reject => bail!("unexpected frame"),
        }
    }
}
