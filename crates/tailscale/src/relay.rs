//! The connection to a DERP relay, which passes packets on to nodes by their key.
use crate::{
    key::{Private, Public},
    map::{Region, RegionId, Relay},
    net::Net,
};
use anyhow::{Context, Result, ensure};
use calibox_transport::Stream;
use futures_util::{StreamExt, stream::FuturesUnordered};
use parking_lot::RwLock;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::mpsc,
    time::timeout,
};
use url::Url;

const MAGIC: &[u8] = "DERP🔑".as_bytes();
const SERVER_KEY: u8 = 1;
const CLIENT_INFO: u8 = 2;
const SEND_PACKET: u8 = 4;
const RECEIVE_PACKET: u8 = 5;
const NOTE_PREFERRED: u8 = 7;
const PING: u8 = 0x12;
const PONG: u8 = 0x13;

const MAX_FRAME: usize = 1024 * 1024;
const MAX_PACKET: usize = 64 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// The server sends something every minute.
const SILENCE: Duration = Duration::from_secs(130);
const MAX_BACKOFF: Duration = Duration::from_secs(20);

pub(crate) enum Outgoing {
    Packet(Public, Vec<u8>),
    /// Whether other nodes should look for this one here.
    Home(bool),
}

pub(crate) struct Incoming {
    pub(crate) region: RegionId,
    pub(crate) from: Public,
    pub(crate) packet: Vec<u8>,
}

async fn open_relay(net: &Net, relay: &Relay) -> Result<Stream> {
    let fixed = [&relay.ipv4, &relay.ipv6];
    let fixed = fixed.iter().find_map(|ip| ip.parse::<IpAddr>().ok());
    let stream = match fixed {
        // The server says where it is, which saves a lookup.
        Some(IpAddr::V4(ip)) => net.tcp(&ip.to_string(), relay.port()).await?,
        _ => net.tcp(&relay.host_name, relay.port()).await?,
    };
    ensure!(
        !relay.cert_name.starts_with("sha256-raw:"),
        "relays with a fixed certificate are not supported"
    );
    let name = if relay.cert_name.is_empty() {
        &relay.host_name
    } else {
        &relay.cert_name
    };
    net.tls(stream, name).await
}

async fn open(net: &Net, region: &Region) -> Result<(Stream, String)> {
    let mut last = None;
    for relay in region.relays() {
        match timeout(OPEN_TIMEOUT, open_relay(net, relay)).await {
            Ok(Ok(stream)) => return Ok((stream, relay.host_name.clone())),
            Ok(Err(error)) => last = Some(error),
            Err(_) => last = Some(anyhow::anyhow!("{} does not answer", relay.host_name)),
        }
    }
    Err(last.context("the region has no relay")?)
}

/// The region that answers first. For networks in which UDP cannot tell the distance.
pub(crate) async fn nearest(net: &Net, regions: &BTreeMap<RegionId, Region>) -> Option<RegionId> {
    let mut attempts: FuturesUnordered<_> = (regions.iter())
        .filter(|(_, region)| region.can_be_home())
        .map(|(id, region)| async move { open(net, region).await.is_ok().then_some(*id) })
        .collect();
    while let Some(result) = attempts.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<(u8, Vec<u8>)> {
    let kind = reader.read_u8().await?;
    let len = reader.read_u32().await? as usize;
    ensure!(len <= MAX_FRAME, "the relay sent too long a frame");
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    Ok((kind, body))
}

fn frame(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(5 + len);
    out.push(kind);
    out.extend((len as u32).to_be_bytes());
    parts.iter().for_each(|part| out.extend(*part));
    out
}

async fn log_in(net: &Net, region: &Region, key: &Private) -> Result<Stream> {
    let (stream, host) = open(net, region).await?;
    let url = Url::parse(&format!("https://{host}/derp"))?;
    let mut stream = net.upgrade(Some(stream), "GET", &url, "DERP", "").await?;
    let (kind, body) = read_frame(&mut stream).await?;
    let server = body
        .strip_prefix(MAGIC)
        .and_then(|key| key.first_chunk::<32>());
    let server = server
        .filter(|_| kind == SERVER_KEY)
        .context("not a relay")?;
    let info = br#"{"version":2,"CanAckPings":true}"#;
    let info = key.sealer(server).seal(info);
    stream
        .write_all(&frame(CLIENT_INFO, &[&key.public(), &info]))
        .await?;
    stream.flush().await?;
    Ok(stream)
}

pub(crate) struct Client {
    pub(crate) id: RegionId,
    pub(crate) region: Region,
    pub(crate) net: Arc<RwLock<Net>>,
    pub(crate) key: Private,
    pub(crate) outgoing: mpsc::Receiver<Outgoing>,
    pub(crate) incoming: mpsc::Sender<Incoming>,
    pub(crate) home: bool,
}

impl Client {
    /// Stays connected until the task is stopped.
    pub(crate) async fn run(mut self) {
        let mut backoff = Duration::from_millis(500);
        loop {
            let net = self.net.read().clone();
            let login = timeout(OPEN_TIMEOUT * 2, log_in(&net, &self.region, &self.key)).await;
            let error = match login {
                Ok(Ok(stream)) => {
                    tracing::debug!(region = self.id, "connected to a Tailscale relay");
                    backoff = Duration::from_millis(500);
                    match self.exchange(stream).await {
                        Ok(()) => return,
                        Err(error) => error,
                    }
                }
                Ok(Err(error)) => error,
                Err(_) => anyhow::anyhow!("login timed out"),
            };
            tracing::debug!(region = self.id, error = %format!("{error:#}"), "Tailscale relay unavailable");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Returns when nobody needs the relay any more.
    async fn exchange(&mut self, stream: Stream) -> Result<()> {
        let (reader, mut writer) = tokio::io::split(stream);
        let (answers, mut to_answer) = mpsc::channel(4);
        let (id, incoming) = (self.id, self.incoming.clone());
        let receive = async move {
            let mut reader = BufReader::with_capacity(32 * 1024, reader);
            loop {
                let (kind, mut body) = timeout(SILENCE, read_frame(&mut reader))
                    .await
                    .context("the relay is silent")??;
                match kind {
                    RECEIVE_PACKET if body.len() > 32 => {
                        let packet = body.split_off(32);
                        let from = body.try_into().unwrap();
                        let packet = Incoming {
                            region: id,
                            from,
                            packet,
                        };
                        incoming.send(packet).await?;
                    }
                    PING => {
                        let _ = answers.try_send(frame(PONG, &[&body]));
                    }
                    _ => {}
                }
            }
        };
        let send = async {
            let home = [u8::from(self.home)];
            writer.write_all(&frame(NOTE_PREFERRED, &[&home])).await?;
            writer.flush().await?;
            loop {
                let mut message = tokio::select! {
                    message = self.outgoing.recv() => message.map(|message| match message {
                        Outgoing::Packet(to, packet) if packet.len() <= MAX_PACKET => {
                            frame(SEND_PACKET, &[&to, &packet])
                        }
                        Outgoing::Packet(..) => Vec::new(),
                        Outgoing::Home(home) => {
                            self.home = home;
                            frame(NOTE_PREFERRED, &[&[u8::from(home)]])
                        }
                    }),
                    Some(answer) = to_answer.recv() => Some(answer),
                };
                let Some(data) = message.take() else {
                    return Ok(());
                };
                writer.write_all(&data).await?;
                if self.outgoing.is_empty() {
                    writer.flush().await?;
                }
            }
        };
        tokio::select! {
            result = receive => result,
            result = send => result,
        }
    }
}

/// Where to ask for our own address, by region.
pub(crate) async fn stun_servers(
    net: &Net,
    regions: &BTreeMap<RegionId, Region>,
) -> Vec<(RegionId, SocketAddr)> {
    let ask = regions.iter().filter_map(|(id, region)| {
        let relay = region.nodes.first()?;
        Some((*id, relay, relay.stun_port()?))
    });
    let lookups = ask.map(|(id, relay, port)| async move {
        let fixed = [&relay.ipv4, &relay.ipv6];
        let mut ips: Vec<IpAddr> = fixed.iter().filter_map(|ip| ip.parse().ok()).collect();
        if ips.is_empty()
            && let Ok(Ok(found)) = timeout(OPEN_TIMEOUT, net.resolve(&relay.host_name, port)).await
        {
            ips = found.iter().map(SocketAddr::ip).collect();
        }
        let first = |v4: bool| ips.iter().find(|ip| ip.is_ipv4() == v4).copied();
        let both = [first(true), first(false)].into_iter().flatten();
        both.map(|ip| (id, SocketAddr::new(ip, port)))
            .collect::<Vec<_>>()
    });
    futures_util::future::join_all(lookups).await.concat()
}
