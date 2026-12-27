//! What the capture needs to know about connections, and the ones without a TCP stream.
use crate::engine::Dispatcher;
use calibox_mitm::{
    CaptureStore, ConnectionGuard, DetectedProtocol, End, MitmRuntime, PacketCapture, Side,
};
use calibox_sniffer::{QuicSniffer, SniffStatus, Sniffer};
use calibox_transport::{Stream, udp::Datagram};
use parking_lot::Mutex;
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

/// Queries and pings are single packets, so they do not say when they are done.
const EXCHANGE_IDLE: Duration = Duration::from_secs(10);
/// A UDP session that was dropped after this much silence has timed out.
const QUIET: Duration = Duration::from_secs(25);
/// Packets in which the name of a QUIC server is looked for.
const MAX_INITIALS: u8 = 6;

/// The network, the source and the destination.
type Key = (&'static str, SocketAddr, String);

struct Exchange {
    record: PacketCapture,
    last: Instant,
}

/// DNS queries that calibox answers, and pings.
pub(crate) struct Capture {
    pub mitm: Arc<MitmRuntime>,
    exchanges: Mutex<HashMap<Key, Exchange>>,
}

impl Capture {
    pub fn new(mitm: Arc<MitmRuntime>) -> Self {
        Self {
            mitm,
            exchanges: Mutex::default(),
        }
    }

    pub fn store(&self) -> &Arc<CaptureStore> {
        self.mitm.capture()
    }

    pub fn has(&self, key: &Key) -> bool {
        self.exchanges.lock().contains_key(key)
    }

    /// Packets with the same key belong to one record until there are none for a while. `start` is
    /// needed unless [`Self::has`] it.
    pub fn exchange(
        self: &Arc<Self>,
        key: Key,
        start: Option<impl FnOnce() -> PacketCapture>,
        packets: impl FnOnce(&PacketCapture),
    ) {
        let mut exchanges = self.exchanges.lock();
        if let Some(exchange) = exchanges.get_mut(&key) {
            packets(&exchange.record);
            exchange.last = Instant::now();
            return;
        }
        let Some(start) = start else {
            return;
        };
        let record = start();
        packets(&record);
        let last = Instant::now();
        exchanges.insert(key.clone(), Exchange { record, last });
        drop(exchanges);
        let capture = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut wait = EXCHANGE_IDLE;
            loop {
                tokio::time::sleep(wait).await;
                let Some(capture) = capture.upgrade() else {
                    return;
                };
                let mut exchanges = capture.exchanges.lock();
                let quiet = match exchanges.get(&key) {
                    Some(exchange) => exchange.last.elapsed(),
                    None => return,
                };
                if quiet >= EXCHANGE_IDLE {
                    let ended = exchanges.remove(&key);
                    drop(exchanges);
                    if let Some(ended) = ended {
                        ended.record.end().timed_out();
                    }
                    return;
                }
                wait = EXCHANGE_IDLE - quiet;
            }
        });
    }
}

pub(crate) fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map
            .into_iter()
            .filter(|(_, value)| !value.is_null())
            .collect(),
        _ => Map::new(),
    }
}

/// How the capture handles a TCP connection.
pub(crate) enum Inspection {
    /// Decrypts it, for this host.
    Https(String),
    Http,
    /// Only records it.
    Relay,
}

pub(crate) struct Inspected {
    pub mitm: Arc<MitmRuntime>,
    pub detected: DetectedProtocol,
    /// What the server is called without TLS.
    pub host: String,
    pub port: u16,
    pub protocol: Option<&'static str>,
    pub connection: ConnectionGuard,
}

impl Inspected {
    /// `None` if nothing has to look at the connection.
    pub fn how(&self) -> Option<Inspection> {
        match &self.detected {
            DetectedProtocol::Tls { sni, .. } => {
                let sni = sni.as_ref().filter(|sni| !sni.is_empty());
                let host = sni.unwrap_or(&self.host);
                if self.mitm.should_intercept(host) {
                    return Some(Inspection::Https(host.clone()));
                }
            }
            DetectedProtocol::Http if self.mitm.should_capture_http() => {
                return Some(Inspection::Http);
            }
            _ => {}
        }
        self.mitm
            .capture()
            .is_enabled()
            .then_some(Inspection::Relay)
    }

    pub async fn run<C, F, Fut>(
        self,
        how: Inspection,
        client: C,
        prefix: Vec<u8>,
        connect: F,
    ) -> anyhow::Result<()>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = anyhow::Result<Stream>> + Send,
    {
        let Self {
            mitm,
            detected,
            host,
            port,
            protocol,
            connection,
        } = self;
        let client = connection.watch(client, Side::Client);
        let end = connection.end().clone();
        let connect = move || async move {
            Ok(calibox_mitm::Watched::new(
                connect().await?,
                end,
                Side::Server,
            ))
        };
        calibox_mitm::in_connection(connection, async move {
            match how {
                Inspection::Https(host) => {
                    calibox_mitm::handle_https_mitm(client, prefix, connect, host, port, mitm).await
                }
                Inspection::Http => {
                    calibox_mitm::handle_http_capture(client, prefix, connect, host, port, mitm)
                        .await
                }
                Inspection::Relay => {
                    let upstream = connect().await?;
                    calibox_mitm::handle_passthrough_capture(
                        client, prefix, upstream, detected, protocol, host, port, mitm,
                    )
                    .await
                }
            }
        })
        .await
    }
}

/// Records the packets of a UDP session.
pub(crate) struct CapturedUdp {
    session: calibox_transport::udp::Association,
    sniffer: Arc<Sniffer>,
    protocol: Option<&'static str>,
    host: String,
    port: u16,
    record: Record,
    last: Instant,
    end: Arc<End>,
}

enum Record {
    Waiting(Option<ConnectionGuard>),
    Open {
        record: PacketCapture,
        /// Still looks for the name of the server.
        name: Option<(Box<QuicSniffer>, u8)>,
    },
}

impl CapturedUdp {
    pub fn new(
        session: calibox_transport::udp::Association,
        sniffer: Arc<Sniffer>,
        connection: ConnectionGuard,
        protocol: Option<&'static str>,
        host: String,
        port: u16,
    ) -> Self {
        Self {
            session,
            sniffer,
            protocol,
            host,
            port,
            end: connection.end().clone(),
            record: Record::Waiting(Some(connection)),
            last: Instant::now(),
        }
    }

    fn packet(&mut self, direction: &'static str, packet: &[u8]) {
        self.last = Instant::now();
        if let Record::Waiting(connection) = &mut self.record
            && let Some(connection) = connection.take()
        {
            let mut quic = Box::new(QuicSniffer::for_capture());
            let status = quic.feed(&self.sniffer, packet);
            let (found, more) = match status {
                SniffStatus::Matched(result) => (Some(result), false),
                SniffStatus::NeedMore => (quic.finish(), true),
                SniffStatus::NotMatched => (None, false),
            };
            let protocol = match &found {
                Some(result) => result.protocol.as_str(),
                None => self.protocol.unwrap_or("udp"),
            };
            let mut extra = object(json!({"port": self.port}));
            let mut host = self.host.clone();
            if protocol == "quic" {
                extra.extend(object(json!({"quic_version": quic_version(packet)})));
                if let Some(sni) = found.and_then(|result| result.domain) {
                    extra.insert("sni".into(), json!(sni));
                    host = sni;
                }
            } else if protocol == "dns" {
                extra.extend(dns_question(packet));
            }
            let port = Some(self.port);
            self.record = Record::Open {
                record: PacketCapture::start(connection, protocol, &host, port, extra),
                name: more.then_some((quic, MAX_INITIALS)),
            };
        } else if let Record::Open { record, name } = &mut self.record
            && direction == "c2s"
            && let Some((quic, left)) = name
        {
            let status = quic.feed(&self.sniffer, packet);
            *left -= 1;
            if let SniffStatus::Matched(result) = &status
                && let Some(sni) = &result.domain
            {
                record.identify(sni.clone(), object(json!({"sni": sni})));
            }
            if *left == 0 || !matches!(status, SniffStatus::NeedMore) {
                *name = None;
            }
        }
        if let Record::Open { record, .. } = &self.record {
            record.packet(
                direction,
                packet,
                format!("{direction} ({} B)", packet.len()),
            );
        }
    }
}

impl Drop for CapturedUdp {
    fn drop(&mut self) {
        if self.last.elapsed() >= QUIET {
            self.end.timed_out();
        }
    }
}

#[async_trait::async_trait]
impl Datagram for CapturedUdp {
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.session.reply_peer()
    }
    async fn send(&mut self, packet: Vec<u8>) -> anyhow::Result<()> {
        self.packet("c2s", &packet);
        self.session.send(packet).await
    }
    async fn recv(&mut self) -> anyhow::Result<Vec<u8>> {
        let packet = self.session.recv().await?;
        self.packet("s2c", &packet);
        Ok(packet)
    }
}

fn quic_version(packet: &[u8]) -> Option<&'static str> {
    let version = packet.get(1..5).filter(|_| packet[0] & 0x80 != 0)?;
    match u32::from_be_bytes(version.try_into().ok()?) {
        1 => Some("1"),
        0x6b33_43cf => Some("2"),
        _ => None,
    }
}

/// The name and the type that a DNS message asks for.
pub(crate) fn dns_question(message: &[u8]) -> Map<String, Value> {
    let read = || {
        let count = u16::from_be_bytes(message.get(4..6)?.try_into().ok()?);
        let mut rest = message.get(12..).filter(|_| count > 0)?;
        let mut name = String::new();
        loop {
            let (&len, after) = rest.split_first()?;
            if len == 0 {
                rest = after;
                break;
            }
            // The only question cannot point to an earlier name.
            let label = after.get(..usize::from(len)).filter(|_| len < 64)?;
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(label).escape_default().to_string());
            rest = &after[usize::from(len)..];
        }
        let kind = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
        let kind = match kind {
            1 => "A".to_owned(),
            2 => "NS".to_owned(),
            5 => "CNAME".to_owned(),
            6 => "SOA".to_owned(),
            12 => "PTR".to_owned(),
            15 => "MX".to_owned(),
            16 => "TXT".to_owned(),
            28 => "AAAA".to_owned(),
            33 => "SRV".to_owned(),
            64 => "SVCB".to_owned(),
            65 => "HTTPS".to_owned(),
            other => format!("TYPE{other}"),
        };
        Some(object(json!({"query": name, "query_type": kind})))
    };
    read().unwrap_or_default()
}

impl Dispatcher {
    pub(crate) fn captures(&self) -> Option<&Arc<Capture>> {
        self.capture
            .as_ref()
            .filter(|capture| capture.store().is_enabled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[&str], kind: u16) -> Vec<u8> {
        let mut message = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name {
            message.push(label.len() as u8);
            message.extend(label.as_bytes());
        }
        message.push(0);
        message.extend(kind.to_be_bytes());
        message.extend([0, 1]);
        message
    }

    #[test]
    fn reads_the_question_of_a_dns_message() {
        let found = dns_question(&query(&["www", "example", "org"], 28));
        assert_eq!(found["query"], "www.example.org");
        assert_eq!(found["query_type"], "AAAA");
        assert_eq!(dns_question(&query(&[], 9999))["query_type"], "TYPE9999");
        let full = query(&["www", "example", "org"], 1);
        for len in 0..full.len() - 2 {
            assert!(dns_question(&full[..len]).is_empty(), "{len}");
        }
    }
}
