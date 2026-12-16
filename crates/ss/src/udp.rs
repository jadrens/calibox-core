use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use bytes::BytesMut;
use calibox_transport::{
    Flow, Handler,
    udp::{Association, Datagram},
};
use shadowsocks::relay::{
    Address,
    udprelay::{MAXIMUM_UDP_PAYLOAD_SIZE, crypto_io, options::UdpSocketControlData as Control},
};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::mpsc::{self, error::TrySendError},
    task::JoinSet,
    time::{Instant, interval, timeout},
};

use crate::{Endpoint, SETUP_TIMEOUT, inbound_flow};

const MAX_SESSIONS: usize = 512;
const QUEUE_DEPTH: usize = 8;
const IDLE: Duration = Duration::from_secs(120);
const MAX_WIRE: usize = 65507;

// SIP022 packet numbers are scoped to the sender session, across destinations.
#[derive(Default)]
struct Window {
    high: u64,
    seen: u128,
}

impl Window {
    fn accept(&mut self, id: u64) -> bool {
        if id > self.high {
            let distance = id - self.high;
            self.seen = if distance >= 128 {
                0
            } else {
                self.seen << distance
            };
            self.high = id;
        }
        let distance = self.high - id;
        if distance >= 128 || self.seen & (1 << distance) != 0 {
            return false;
        }
        self.seen |= 1 << distance;
        true
    }
}

#[derive(Default)]
struct Sessions(HashMap<u64, (Instant, Window)>);

impl Sessions {
    fn accept(&mut self, session: u64, packet: u64, limit: usize) -> bool {
        if self.0.len() >= limit && !self.0.contains_key(&session) {
            self.expire();
            if self.0.len() >= limit {
                return false;
            }
        }
        let (last, window) = self
            .0
            .entry(session)
            .or_insert_with(|| (Instant::now(), Window::default()));
        if !window.accept(packet) {
            return false;
        }
        *last = Instant::now();
        true
    }

    fn expire(&mut self) {
        self.0.retain(|_, (last, _)| last.elapsed() < IDLE);
    }
}

enum Direction {
    Request,
    Reply,
}

impl Endpoint {
    fn encode(
        &self,
        direction: Direction,
        addr: &Address,
        ctrl: &mut Control,
        data: &[u8],
    ) -> Result<BytesMut> {
        ensure!(data.len() <= MAX_WIRE, "oversized UDP payload");
        ctrl.packet_id = ctrl
            .packet_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("SS2022 packet counter exhausted"))?;
        let method = self.config.method();
        let key = self.config.key();
        // Initialize space for the optional SIP022 padding on empty datagrams.
        let capacity =
            data.len() + addr.serialized_len() + 80 + if data.is_empty() { 900 } else { 0 };
        let mut wire = BytesMut::zeroed(capacity);
        wire.clear();
        match direction {
            Direction::Request => crypto_io::encrypt_client_payload(
                &self.context,
                method,
                key,
                addr,
                ctrl,
                &[],
                data,
                &mut wire,
            ),
            Direction::Reply => crypto_io::encrypt_server_payload(
                &self.context,
                method,
                key,
                addr,
                ctrl,
                data,
                &mut wire,
            ),
        }
        ensure!(wire.len() <= MAX_WIRE, "oversized Shadowsocks UDP datagram");
        if method.is_aead() {
            self.context
                .check_nonce_replay(method, &wire[..method.salt_len()])?;
        }
        Ok(wire)
    }

    fn decode(
        &self,
        direction: Direction,
        wire: &mut [u8],
    ) -> Option<(usize, Address, Option<Control>)> {
        let method = self.config.method();
        let key = self.config.key();
        // Decryption moves the payload to offset zero. Save the v1 salt first and
        // register it only after authentication. SIP022 uses session windows.
        let salt = if method.is_aead() {
            Some(wire.get(..method.salt_len())?.to_vec())
        } else {
            None
        };
        let result = match direction {
            Direction::Request => {
                crypto_io::decrypt_client_payload(&self.context, method, key, wire, None)
            }
            Direction::Reply => crypto_io::decrypt_server_payload(&self.context, method, key, wire),
        }
        .ok()?;
        if let Some(salt) = salt {
            self.context.check_nonce_replay(method, &salt).ok()?;
        }
        Some(result)
    }
}

struct Client {
    socket: Association,
    endpoint: Arc<Endpoint>,
    target: Address,
    control: Control,
    replies: Sessions,
}

pub(super) async fn connect(endpoint: Arc<Endpoint>, target: Address) -> Result<Association> {
    let addr = endpoint.config.addr();
    let host = addr.host();
    let socket = match &endpoint.dialer {
        Some(dialer) => dialer.udp(&host, addr.port()).await?,
        None => direct_socket(&host, addr.port()).await?,
    };
    let mut control = Control::default();
    control.client_session_id = rand::random();
    Ok(Box::new(Client {
        socket,
        endpoint,
        target,
        control,
        replies: Sessions::default(),
    }))
}

async fn direct_socket(host: &str, port: u16) -> Result<Association> {
    let mut last_error = None;
    for peer in lookup_host((host, port)).await? {
        let bind = match peer {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let socket = match calibox_transport::net::udp_socket(bind) {
            Ok(socket) => socket,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };

        let socket = UdpSocket::from_std(socket)?;
        if let Err(error) = socket.connect(peer).await {
            last_error = Some(error);
            continue;
        }
        return Ok(Box::new(calibox_transport::udp::Connected(socket)));
    }
    Err(last_error
        .map(Into::into)
        .unwrap_or_else(|| anyhow!("no Shadowsocks UDP server address")))
}

#[async_trait]
impl Datagram for Client {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let wire =
            self.endpoint
                .encode(Direction::Request, &self.target, &mut self.control, &packet)?;
        timeout(SETUP_TIMEOUT, self.socket.send(wire.into())).await?
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        timeout(IDLE, async {
            loop {
                let mut buf = self.socket.recv().await?;
                let Some((len, source, ctrl)) = self.endpoint.decode(Direction::Reply, &mut buf)
                else {
                    continue;
                };
                if let Some(ctrl) = ctrl
                    && (ctrl.client_session_id != self.control.client_session_id
                        || !self
                            .replies
                            .accept(ctrl.server_session_id, ctrl.packet_id, 64))
                {
                    continue;
                }
                // A remote resolver may replace the requested domain with an IP.
                if matches!(self.target, Address::SocketAddress(_)) && source != self.target {
                    continue;
                }
                buf.truncate(len);
                return Ok(buf);
            }
        })
        .await?
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct Route {
    peer: SocketAddr,
    session: Option<u64>,
    target: Address,
}

struct Server {
    socket: UdpSocket,
    endpoint: Arc<Endpoint>,
    handler: Arc<dyn Handler>,
}

pub(super) async fn serve(
    socket: UdpSocket,
    name: &str,
    endpoint: Arc<Endpoint>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let server = Arc::new(Server {
        socket,
        endpoint,
        handler,
    });
    let mut tasks = JoinSet::new();
    let mut routes: HashMap<Route, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut requests = Sessions::default();
    let mut sweep = interval(IDLE / 2);
    let mut buf = vec![0; MAXIMUM_UDP_PAYLOAD_SIZE];
    loop {
        tokio::select! {
            _ = sweep.tick() => requests.expire(),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(route) => {
                        // A packet may have already started a replacement worker.
                        if routes.get(&route).is_some_and(mpsc::Sender::is_closed) {
                            routes.remove(&route);
                        }
                    }
                    Err(_) => routes.retain(|_, tx| !tx.is_closed()),
                }
            }
            received = server.socket.recv_from(&mut buf) => {
                let (n, peer) = received?;
                let Some((len, target, ctrl)) = server.endpoint.decode(Direction::Request, &mut buf[..n]) else {
                    continue;
                };
                if let Some(control) = &ctrl
                    && !requests.accept(control.client_session_id, control.packet_id, MAX_SESSIONS * 8) {
                    continue;
                }
                let route = Route { peer, session: ctrl.map(|c| c.client_session_id), target };
                let packet = buf[..len].to_vec();
                let first = match routes.get(&route) {
                    Some(tx) => match tx.try_send(packet) {
                        Ok(()) | Err(TrySendError::Full(_)) => continue,
                        Err(TrySendError::Closed(data)) => data,
                    },
                    None => packet,
                };
                if tasks.len() >= MAX_SESSIONS {
                    continue;
                }
                let Ok(flow) = inbound_flow(name, peer, &route.target) else { continue };
                let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
                routes.insert(route.clone(), tx);
                let server = server.clone();
                tasks.spawn(async move {
                    let _ = server.relay(&route, flow, first, rx).await;
                    route
                });
            }
        }
    }
}

impl Server {
    async fn relay(
        &self,
        route: &Route,
        flow: Flow,
        first: Vec<u8>,
        mut packets: mpsc::Receiver<Vec<u8>>,
    ) -> Result<()> {
        let mut control = Control::default();
        control.client_session_id = route.session.unwrap_or_default();
        control.server_session_id = rand::random();
        let upstream = timeout(SETUP_TIMEOUT, self.handler.associate(flow.clone())).await??;
        if let Some(mut session) = upstream {
            timeout(SETUP_TIMEOUT, session.send(first)).await??;
            loop {
                tokio::select! {
                    packet = packets.recv() => {
                        let Some(data) = packet else { return Ok(()) };
                        timeout(SETUP_TIMEOUT, session.send(data)).await??;
                    }
                    reply = session.recv() => {
                        self.reply(route, &mut control, &reply?).await?;
                    }
                    _ = tokio::time::sleep(IDLE) => return Ok(()),
                }
            }
        }
        let mut packet = Some(first);
        while let Some(data) = packet {
            let reply = timeout(SETUP_TIMEOUT, self.handler.exchange(flow.clone(), data)).await??;
            self.reply(route, &mut control, &reply).await?;
            packet = timeout(IDLE, packets.recv()).await?;
        }
        Ok(())
    }

    async fn reply(&self, route: &Route, control: &mut Control, data: &[u8]) -> Result<()> {
        let wire = self
            .endpoint
            .encode(Direction::Reply, &route.target, control, data)?;
        if timeout(SETUP_TIMEOUT, self.socket.send_to(&wire, route.peer)).await?? != wire.len() {
            bail!("short Shadowsocks UDP reply");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn packet_windows_reorder_reject_duplicates_and_expire() {
        let mut sessions = Sessions::default();
        assert!(sessions.accept(1, 0, 2));
        assert!(sessions.accept(1, 130, 2));
        assert!(sessions.accept(1, 3, 2));
        assert!(!sessions.accept(1, 2, 2));
        assert!(!sessions.accept(1, 3, 2));
        assert!(sessions.accept(2, 3, 2));
        assert!(!sessions.accept(3, 3, 2));
        assert!(sessions.accept(1, u64::MAX, 2));
        assert!(!sessions.accept(1, 0, 2));
        tokio::time::advance(IDLE).await;
        assert!(sessions.accept(3, 3, 2));
        assert_eq!(sessions.0.len(), 1);
    }
}
