use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn::Connection;
use tokio::sync::mpsc;

use crate::{TIMEOUT, wire};

const MAX_PAYLOAD: usize = 65_507;
const MAX_PARTIAL: usize = 64;
const MAX_ASSOCIATIONS: usize = 1024;
const MAX_PMTUD_RETRIES: usize = 3;

pub struct Packet {
    pub session: u32,
    pub address: String,
    pub payload: Vec<u8>,
}

impl Packet {
    fn prepare_header(&self, packet_id: u16) -> Result<Vec<u8>> {
        ensure!(
            self.payload.len() <= MAX_PAYLOAD,
            "oversized HY2 UDP payload"
        );
        let mut header = Vec::new();
        header.put_u32(self.session);
        header.put_u16(packet_id);
        header.extend_from_slice(&[0, 1]);
        wire::put_field(&mut header, self.address.as_bytes())?;
        Ok(header)
    }

    fn set_packet_id(header: &mut [u8], packet_id: u16) {
        header[4..6].copy_from_slice(&packet_id.to_be_bytes());
    }

    /// Sends all fragments using a non-blocking datagram sender, retrying from
    /// fragment 0 with a fresh `packet_id` on mid-flight PMTUD MTU shrink.
    fn send_with_nowait(
        self,
        mut max_datagram_size: impl FnMut() -> Option<usize>,
        mut next_id: impl FnMut() -> u16,
        mut send_frame: impl FnMut(Bytes) -> std::result::Result<(), quinn::SendDatagramError>,
    ) -> Result<()> {
        let mut header = self.prepare_header(next_id())?;
        let header_len = header.len();

        for attempt in 0..MAX_PMTUD_RETRIES {
            let mtu = max_datagram_size().context("QUIC DATAGRAM unavailable")?;
            let chunk = mtu
                .checked_sub(header_len)
                .filter(|n| *n > 0)
                .context("HY2 address exceeds datagram size")?;
            let count = self.payload.len().div_ceil(chunk).max(1);
            header[7] = u8::try_from(count).context("too many HY2 UDP fragments")?;
            let mut retry = false;
            for index in 0..count {
                header[6] = index as u8;
                let start = index * chunk;
                let end = ((index + 1) * chunk).min(self.payload.len());
                let mut frame = BytesMut::with_capacity(header_len + (end - start));
                frame.extend_from_slice(&header);
                frame.extend_from_slice(&self.payload[start..end]);
                let sent = send_frame(frame.freeze());
                match sent {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::TooLarge)
                        if attempt + 1 < MAX_PMTUD_RETRIES =>
                    {
                        if index > 0 {
                            Self::set_packet_id(&mut header, next_id());
                        }
                        retry = true;
                        break;
                    }
                    Err(quinn::SendDatagramError::TooLarge) => {
                        tracing::debug!("HY2 UDP datagram dropped after PMTUD MTU shrink");
                        return Ok(());
                    }
                    Err(
                        quinn::SendDatagramError::Disabled
                        | quinn::SendDatagramError::UnsupportedByPeer,
                    ) => {
                        tracing::debug!("HY2 UDP datagram skipped: peer datagrams disabled");
                        return Ok(());
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            if !retry {
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn send_nowait(
        self,
        conn: &Connection,
        next_id: impl FnMut() -> u16,
    ) -> Result<()> {
        self.send_with_nowait(
            || conn.max_datagram_size(),
            next_id,
            |frame| conn.send_datagram(frame),
        )
    }

    pub async fn send(
        self,
        conn: &Connection,
        mut next_id: impl FnMut() -> u16,
    ) -> Result<()> {
        let mut header = self.prepare_header(next_id())?;
        let header_len = header.len();

        for attempt in 0..MAX_PMTUD_RETRIES {
            let mtu = conn
                .max_datagram_size()
                .context("QUIC DATAGRAM unavailable")?;
            let chunk = mtu
                .checked_sub(header_len)
                .filter(|n| *n > 0)
                .context("HY2 address exceeds datagram size")?;
            let count = self.payload.len().div_ceil(chunk).max(1);
            header[7] = u8::try_from(count).context("too many HY2 UDP fragments")?;
            let mut retry = false;
            for index in 0..count {
                header[6] = index as u8;
                let start = index * chunk;
                let end = ((index + 1) * chunk).min(self.payload.len());
                let mut frame = BytesMut::with_capacity(header_len + (end - start));
                frame.extend_from_slice(&header);
                frame.extend_from_slice(&self.payload[start..end]);
                let sent = conn.send_datagram_wait(frame.freeze()).await;
                match sent {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::TooLarge)
                        if attempt + 1 < MAX_PMTUD_RETRIES =>
                    {
                        if index > 0 {
                            Self::set_packet_id(&mut header, next_id());
                        }
                        retry = true;
                        break;
                    }
                    Err(quinn::SendDatagramError::TooLarge) => {
                        tracing::debug!("HY2 UDP datagram dropped after PMTUD MTU shrink");
                        return Ok(());
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            if !retry {
                return Ok(());
            }
        }
        Ok(())
    }
}

struct PartialPacket {
    address: String,
    created: Instant,
    seq: u64,
    fragments: Vec<Option<Vec<u8>>>,
    size: usize,
    remaining: u8,
}

#[derive(Default)]
pub struct Receiver {
    partial: HashMap<(u32, u16), PartialPacket>,
    next_seq: u64,
}

impl Receiver {
    pub async fn receive(&mut self, conn: &Connection) -> Result<Packet> {
        loop {
            let frame = conn.read_datagram().await?;
            if let Ok(Some(packet)) = self.decode(&frame).await {
                return Ok(packet);
            }
        }
    }

    async fn decode(&mut self, mut frame: &[u8]) -> Result<Option<Packet>> {
        ensure!(frame.len() >= 9, "truncated HY2 UDP header");
        let session = frame.get_u32();
        let packet_id = frame.get_u16();
        let index = frame.get_u8() as usize;
        let count = frame.get_u8();
        let address = wire::field(&mut frame).await?;
        ensure!(
            !address.is_empty() && frame.len() <= MAX_PAYLOAD,
            "invalid HY2 UDP frame"
        );
        if count == 1 {
            return Ok(Some(Packet {
                session,
                address,
                payload: frame.to_vec(),
            }));
        }

        ensure!(index < count as usize, "invalid HY2 fragment number");
        let key = (session, packet_id);
        self.partial.retain(|_, p| p.created.elapsed() < TIMEOUT);
        if self.partial.len() >= MAX_PARTIAL
            && !self.partial.contains_key(&key)
            && let Some(oldest) = self
                .partial
                .iter()
                .min_by_key(|(_, p)| (p.created, p.seq))
                .map(|(k, _)| *k)
        {
            self.partial.remove(&oldest);
        }
        let partial = self.partial.entry(key).or_insert_with(|| {
            self.next_seq = self.next_seq.wrapping_add(1);
            PartialPacket {
                address: address.clone(),
                created: Instant::now(),
                seq: self.next_seq,
                fragments: vec![None; count as usize],
                size: 0,
                remaining: count,
            }
        });
        ensure!(
            partial.address == address && partial.fragments.len() == count as usize,
            "inconsistent HY2 UDP fragments"
        );
        if partial.fragments[index].is_some() {
            return Ok(None);
        }
        ensure!(
            partial.size + frame.len() <= MAX_PAYLOAD,
            "oversized fragmented HY2 payload"
        );
        partial.size += frame.len();
        partial.fragments[index] = Some(frame.to_vec());
        partial.remaining -= 1;
        if partial.remaining != 0 {
            return Ok(None);
        }
        let mut payload = Vec::with_capacity(partial.size);
        let packet = self.partial.remove(&key).unwrap();
        for fragment in packet.fragments.into_iter().flatten() {
            payload.extend(fragment);
        }
        Ok(Some(Packet {
            session,
            address,
            payload,
        }))
    }
}

type Reply = (String, Vec<u8>);
/// Local flows that may share one HY2 session: inbound name, account and client endpoint.
pub type Source = (String, Option<usize>, SocketAddr);

enum Route {
    Single(mpsc::Sender<Reply>),
    /// Numeric targets of one local endpoint. The server keeps one socket per
    /// session, so sharing it is what gives the endpoint a stable mapping.
    /// The peer reassembles fragments by session and packet ID, so the flows
    /// of a shared session draw their IDs from one counter.
    Shared(HashMap<SocketAddr, mpsc::Sender<Reply>>, Arc<AtomicU16>),
}

fn next_packet_id(ids: &AtomicU16) -> u16 {
    loop {
        let id = ids.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if id != 0 {
            return id;
        }
    }
}

impl Route {
    fn sender(&self, address: &str) -> Option<&mpsc::Sender<Reply>> {
        match self {
            Self::Single(tx) => Some(tx),
            Self::Shared(peers, _) => {
                let sender = address.parse::<SocketAddr>().ok()?;
                // An unsolicited sender goes to the same owner the DIRECT
                // full-cone table picks: the smallest target of that family.
                peers.get(&sender).or_else(|| {
                    peers
                        .iter()
                        .filter(|(target, _)| {
                            calibox_transport::udp::same_reply_family(**target, sender)
                        })
                        .min_by_key(|(target, _)| *target)
                        .map(|(_, tx)| tx)
                })
            }
        }
    }
}

#[derive(Default)]
struct Table {
    sessions: HashMap<u32, Route>,
    sources: HashMap<Source, u32>,
    associations: usize,
}

impl Table {
    fn attach(
        &mut self,
        next_session: &AtomicU32,
        target: Option<SocketAddr>,
        source: Source,
        tx: mpsc::Sender<Reply>,
    ) -> Result<(u32, Option<Source>, Arc<AtomicU16>)> {
        let joined = target.and_then(|target| {
            let session = *self.sources.get(&source)?;
            match self.sessions.get_mut(&session)? {
                Route::Shared(peers, ids) if !peers.contains_key(&target) => {
                    peers.insert(target, tx.clone());
                    Some((session, ids.clone()))
                }
                _ => None,
            }
        });
        if let Some((session, ids)) = joined {
            return Ok((session, Some(source), ids));
        }
        let session = next_session.fetch_add(1, Ordering::Relaxed);
        ensure!(
            !self.sessions.contains_key(&session),
            "HY2 UDP session busy"
        );
        let ids = Arc::<AtomicU16>::default();
        // A domain target, or a second flow to a target the shared
        // session already has, keeps a session of its own.
        match target {
            Some(target) if !self.sources.contains_key(&source) => {
                let peers = HashMap::from([(target, tx)]);
                self.sessions
                    .insert(session, Route::Shared(peers, ids.clone()));
                self.sources.insert(source.clone(), session);
                Ok((session, Some(source), ids))
            }
            _ => {
                self.sessions.insert(session, Route::Single(tx));
                Ok((session, None, ids))
            }
        }
    }
}

type Pending = Mutex<Table>;

pub struct Client {
    pending: Arc<Pending>,
    next_session: AtomicU32,
}

impl Client {
    pub fn new(conn: Connection) -> Self {
        let pending = Arc::new(Pending::default());
        let replies = pending.clone();
        tokio::spawn(async move {
            let mut receiver = Receiver::default();
            while let Ok(packet) = receiver.receive(&conn).await {
                let table = replies.lock().unwrap();
                if let Some(tx) = table
                    .sessions
                    .get(&packet.session)
                    .and_then(|route| route.sender(&packet.address))
                {
                    let _ = tx.try_send((packet.address, packet.payload));
                }
            }
            // Dropping the senders ends every association; their Drop keeps the count.
            replies.lock().unwrap().sessions.clear();
        });
        Self {
            pending,
            next_session: AtomicU32::new(1),
        }
    }

    pub fn associate(
        &self,
        owner: Arc<crate::client::Session>,
        address: String,
        source: Source,
    ) -> Result<calibox_transport::udp::Association> {
        let conn = owner.conn.clone();
        let (tx, rx) = mpsc::channel(64);
        let target = address.parse::<SocketAddr>().ok();
        let mut table = self.pending.lock().unwrap();
        ensure!(conn.close_reason().is_none(), "HY2 UDP connection closed");
        ensure!(
            table.associations < MAX_ASSOCIATIONS,
            "HY2 UDP session limit reached"
        );
        let (session, shared, packet_ids) = table.attach(&self.next_session, target, source, tx)?;
        table.associations += 1;
        let guard = Arc::new(Guard {
            _owner: owner,
            pending: self.pending.clone(),
            session,
            target,
            shared,
        });
        let send = SendHalf {
            _guard: guard.clone(),
            session,
            conn,
            address,
            packet_ids,
        };
        let recv = RecvHalf {
            _guard: guard,
            target,
            reply_peer: None,
            rx,
        };
        Ok(Box::new(Association {
            parts: Some((send, recv)),
        }))
    }
}

struct Guard {
    // A dialer switch may drop the old outbound before this UDP flow closes.
    _owner: Arc<crate::client::Session>,
    pending: Arc<Pending>,
    session: u32,
    target: Option<SocketAddr>,
    shared: Option<Source>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut table = self.pending.lock().unwrap();
        table.associations -= 1;
        let (Some(source), Some(target)) = (&self.shared, self.target) else {
            table.sessions.remove(&self.session);
            return;
        };
        if let Some(Route::Shared(peers, _)) = table.sessions.get_mut(&self.session) {
            peers.remove(&target);
            if !peers.is_empty() {
                return;
            }
            table.sessions.remove(&self.session);
        }
        if table.sources.get(source) == Some(&self.session) {
            table.sources.remove(source);
        }
    }
}

struct SendHalf {
    _guard: Arc<Guard>,
    session: u32,
    conn: Connection,
    address: String,
    packet_ids: Arc<AtomicU16>,
}

#[async_trait::async_trait]
impl calibox_transport::udp::DatagramSend for SendHalf {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        Packet {
            session: self.session,
            address: self.address.clone(),
            payload,
        }
        .send(&self.conn, || next_packet_id(&self.packet_ids))
        .await
    }
}

struct RecvHalf {
    _guard: Arc<Guard>,
    target: Option<SocketAddr>,
    reply_peer: Option<SocketAddr>,
    rx: mpsc::Receiver<Reply>,
}

#[async_trait::async_trait]
impl calibox_transport::udp::DatagramRecv for RecvHalf {
    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let (address, payload) = self.rx.recv().await.context("HY2 UDP connection closed")?;
            if let Some(target) = self.target {
                if let Ok(sender) = address.parse::<SocketAddr>() {
                    if !calibox_transport::udp::same_reply_family(target, sender) {
                        continue;
                    }
                    self.reply_peer = Some(sender);
                } else {
                    self.reply_peer = None;
                }
            } else {
                self.reply_peer = None;
            }
            return Ok(payload);
        }
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.reply_peer
    }
}

struct Association {
    parts: Option<(SendHalf, RecvHalf)>,
}

#[async_trait::async_trait]
impl calibox_transport::udp::Datagram for Association {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        use calibox_transport::udp::DatagramSend;
        self.parts
            .as_mut()
            .context("HY2 UDP association split")?
            .0
            .send(payload)
            .await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        use calibox_transport::udp::DatagramRecv;
        self.parts
            .as_mut()
            .context("HY2 UDP association split")?
            .1
            .recv()
            .await
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        use calibox_transport::udp::DatagramRecv;
        self.parts.as_ref().and_then(|(_, rx)| rx.reply_peer())
    }

    fn try_split(
        &mut self,
    ) -> Option<(
        Box<dyn calibox_transport::udp::DatagramSend>,
        Box<dyn calibox_transport::udp::DatagramRecv>,
    )> {
        self.parts.take().map(|(tx, rx)| {
            (
                Box::new(tx) as Box<dyn calibox_transport::udp::DatagramSend>,
                Box::new(rx) as Box<dyn calibox_transport::udp::DatagramRecv>,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flows_sharing_a_session_share_packet_ids() -> Result<()> {
        let mut table = Table::default();
        let next = AtomicU32::new(1);
        let source = |port| {
            (
                "in".to_owned(),
                None,
                SocketAddr::from(([192, 0, 2, 1], port)),
            )
        };
        let target = |port| Some(SocketAddr::from(([198, 51, 100, 1], port)));
        let tx = || mpsc::channel(1).0;

        let (first, _, a) = table.attach(&next, target(1), source(1), tx())?;
        let (second, _, b) = table.attach(&next, target(2), source(1), tx())?;
        assert_eq!(first, second);
        assert_eq!(
            [next_packet_id(&a), next_packet_id(&b), next_packet_id(&a)],
            [1, 2, 3]
        );

        // Separate sessions number their packets independently.
        for (target, source) in [
            (target(1), source(1)),
            (target(1), source(2)),
            (None, source(1)),
        ] {
            let (session, _, ids) = table.attach(&next, target, source, tx())?;
            assert_ne!(session, first);
            assert_eq!(next_packet_id(&ids), 1);
        }

        a.store(u16::MAX, Ordering::Relaxed);
        assert_eq!(next_packet_id(&b), 1);
        Ok(())
    }

    #[tokio::test]
    async fn reassembles_out_of_order_and_discards_duplicates() -> Result<()> {
        let mut rx = Receiver::default();
        let mut frame = vec![0, 0, 0, 9, 0, 1, 1, 2];
        wire::put_field(&mut frame, b"host.invalid:53")?;
        frame.extend_from_slice(b"two");
        assert!(rx.decode(&frame).await?.is_none());
        assert!(rx.decode(&frame).await?.is_none());
        frame[6] = 2;
        assert!(rx.decode(&frame).await.is_err());
        frame[6] = 0;
        frame.truncate(frame.len() - 3);
        frame.extend_from_slice(b"one");
        let packet = rx.decode(&frame).await?.unwrap();
        assert_eq!(packet.session, 9);
        assert_eq!(packet.payload, b"onetwo");
        assert!(rx.partial.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn fragment_table_evicts_oldest_when_full() -> Result<()> {
        let mut rx = Receiver::default();
        for pid in 1..=(MAX_PARTIAL as u16) {
            let mut frame = Vec::new();
            frame.extend_from_slice(&1u32.to_be_bytes());
            frame.extend_from_slice(&pid.to_be_bytes());
            frame.extend_from_slice(&[0, 2]);
            wire::put_field(&mut frame, b"host.invalid:53")?;
            frame.extend_from_slice(b"part1");
            assert!(rx.decode(&frame).await?.is_none());
        }
        assert_eq!(rx.partial.len(), MAX_PARTIAL);

        // A 65th incomplete packet evicts the oldest entry (pid = 1) rather than being dropped.
        let new_pid = (MAX_PARTIAL as u16) + 1;
        let mut f0 = Vec::new();
        f0.extend_from_slice(&1u32.to_be_bytes());
        f0.extend_from_slice(&new_pid.to_be_bytes());
        f0.extend_from_slice(&[0, 2]);
        wire::put_field(&mut f0, b"host.invalid:53")?;
        f0.extend_from_slice(b"alpha");
        assert!(rx.decode(&f0).await?.is_none());
        assert_eq!(rx.partial.len(), MAX_PARTIAL);
        assert!(!rx.partial.contains_key(&(1, 1)));

        // Completing the 65th packet succeeds and frees its slot.
        let mut f1 = Vec::new();
        f1.extend_from_slice(&1u32.to_be_bytes());
        f1.extend_from_slice(&new_pid.to_be_bytes());
        f1.extend_from_slice(&[1, 2]);
        wire::put_field(&mut f1, b"host.invalid:53")?;
        f1.extend_from_slice(b"beta");
        let packet = rx.decode(&f1).await?.unwrap();
        assert_eq!(packet.payload, b"alphabeta");
        assert_eq!(rx.partial.len(), MAX_PARTIAL - 1);
        Ok(())
    }

    #[tokio::test]
    async fn pmtud_shrink_mid_packet_retries_with_fresh_packet_id() -> Result<()> {
        // Header for "host.invalid:53" is 4 + 2 + 2 + 1 + 15 = 24 bytes.
        // Initial MTU 44 -> chunk 20 -> 35-byte payload splits into 2 fragments (20 + 15).
        // After fragment 0 succeeds, PMTUD shrinks MTU to 36 -> chunk 12 -> 3 fragments (12 + 12 + 11).
        let payload: Vec<u8> = (0u8..35).collect();
        let mtu = std::cell::Cell::new(44usize);
        let mut next_pid = 0u16;
        let mut sent_frames = Vec::new();
        let mut shrank = false;

        Packet {
            session: 7,
            address: "host.invalid:53".to_owned(),
            payload: payload.clone(),
        }
        .send_with_nowait(
            || Some(mtu.get()),
            || {
                next_pid = next_pid.wrapping_add(1).max(1);
                next_pid
            },
            |frame| {
                // Shrink MTU on fragment 1 of the first attempt.
                if !shrank && frame[6] == 1 {
                    shrank = true;
                    mtu.set(36);
                    return Err(quinn::SendDatagramError::TooLarge);
                }
                if frame.len() > mtu.get() {
                    return Err(quinn::SendDatagramError::TooLarge);
                }
                sent_frames.push(frame);
                Ok(())
            },
        )?;

        // First attempt sent fragment 0 with pid=1 (count=2); retry allocated pid=2 (count=3).
        assert_eq!(next_pid, 2);
        assert_eq!(sent_frames.len(), 4);
        assert_eq!(u16::from_be_bytes([sent_frames[0][4], sent_frames[0][5]]), 1);
        assert_eq!(sent_frames[0][7], 2);
        for (idx, frame) in sent_frames[1..].iter().enumerate() {
            assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 2);
            assert_eq!(frame[6], idx as u8);
            assert_eq!(frame[7], 3);
        }

        // Receiver ignores the orphaned pid=1 fragment and reassembles pid=2 cleanly.
        let mut rx = Receiver::default();
        let mut reassembled = None;
        for frame in &sent_frames {
            if let Some(pkt) = rx.decode(frame).await? {
                reassembled = Some(pkt);
            }
        }
        let pkt = reassembled.expect("packet reassembled after mid-flight PMTUD shrink");
        assert_eq!(pkt.session, 7);
        assert_eq!(pkt.payload, payload);
        Ok(())
    }
}
