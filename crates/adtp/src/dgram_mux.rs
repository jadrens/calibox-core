//! Session-multiplexed, MTU-fragmented datagram layer over [`AdtpConnection`].
//!
//! Wire format per ADTP `Frame::Datagram` payload:
//! `[session_id: u32 BE (!= 0)][pkt_id: u16 BE (!= 0)][frag_idx: u8][frag_cnt: u8 (!= 0)][chunk]`

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::mpsc;

use crate::engine::AdtpConnection;
use crate::error::{AdtpError, Result};

/// Fixed header length prepended to each ADTP datagram fragment.
pub const HEADER_LEN: usize = 8;
/// Maximum reassembled datagram payload size (UDP payload limit).
pub const MAX_PAYLOAD: usize = 65_535;
/// Maximum number of concurrently incomplete fragmented datagrams per assembler.
pub const MAX_PARTIAL: usize = 64;
/// Maximum time an incomplete fragmented datagram is retained.
pub const PARTIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-session inbound datagram queue depth on the client demuxer.
const SESSION_RX_QUEUE: usize = 256;

/// Allocate the next non-zero 16-bit packet identifier.
#[inline]
pub fn next_packet_id(ids: &AtomicU16) -> u16 {
    loop {
        let id = ids.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if id != 0 {
            return id;
        }
    }
}

/// Allocate the next non-zero 32-bit session identifier.
#[inline]
fn next_session_id(ids: &AtomicU32) -> u32 {
    loop {
        let id = ids.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if id != 0 {
            return id;
        }
    }
}

/// Send `payload` over `conn` tagged with `session_id`, fragmenting across multiple ADTP
/// datagrams when it exceeds `conn.max_datagram_payload()`.
pub fn send_fragmented(
    conn: &AdtpConnection,
    session_id: u32,
    mut next_pkt_id: impl FnMut() -> u16,
    payload: &[u8],
) -> Result<()> {
    if session_id == 0 {
        return Err(AdtpError::InvalidConfig(
            "datagram session_id must be non-zero".into(),
        ));
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(AdtpError::InvalidConfig(format!(
            "datagram payload {} exceeds {MAX_PAYLOAD}",
            payload.len()
        )));
    }
    let chunk = conn
        .max_datagram_payload()
        .saturating_sub(HEADER_LEN)
        .max(256);
    if payload.len() <= chunk {
        let pkt_id = next_pkt_id();
        let mut frame = BytesMut::with_capacity(HEADER_LEN + payload.len());
        frame.put_u32(session_id);
        frame.put_u16(pkt_id);
        frame.put_u8(0);
        frame.put_u8(1);
        frame.extend_from_slice(payload);
        return conn.send_datagram(frame.freeze());
    }
    let count = payload.len().div_ceil(chunk);
    let frag_cnt = u8::try_from(count)
        .map_err(|_| AdtpError::InvalidConfig(format!("too many datagram fragments: {count}")))?;
    let pkt_id = next_pkt_id();
    for idx in 0..count {
        let start = idx * chunk;
        let end = (start + chunk).min(payload.len());
        let mut frame = BytesMut::with_capacity(HEADER_LEN + (end - start));
        frame.put_u32(session_id);
        frame.put_u16(pkt_id);
        frame.put_u8(idx as u8);
        frame.put_u8(frag_cnt);
        frame.extend_from_slice(&payload[start..end]);
        conn.send_datagram(frame.freeze())?;
    }
    Ok(())
}

struct Partial {
    created: Instant,
    seq: u64,
    fragments: Vec<Option<Vec<u8>>>,
    size: usize,
    remaining: u8,
}

/// Bounded fragment reassembler keyed by `(session_id, pkt_id)`.
#[derive(Default)]
pub struct FragmentAssembler {
    partial: HashMap<(u32, u16), Partial>,
    next_seq: u64,
}

impl FragmentAssembler {
    /// Feed one raw ADTP datagram payload. Returns `(session_id, body)` once complete.
    pub fn feed(&mut self, mut frame: Bytes) -> Option<(u32, Bytes)> {
        if frame.len() < HEADER_LEN {
            return None;
        }
        let session_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let pkt_id = u16::from_be_bytes([frame[4], frame[5]]);
        let frag_idx = frame[6] as usize;
        let frag_cnt = frame[7];
        if session_id == 0 || pkt_id == 0 || frag_cnt == 0 || frag_idx >= usize::from(frag_cnt) {
            return None;
        }
        if frag_cnt == 1 {
            return Some((session_id, frame.split_off(HEADER_LEN)));
        }
        let body = &frame[HEADER_LEN..];
        let now = Instant::now();
        self.partial
            .retain(|_, p| now.saturating_duration_since(p.created) < PARTIAL_TIMEOUT);
        let key = (session_id, pkt_id);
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
            Partial {
                created: now,
                seq: self.next_seq,
                fragments: vec![None; usize::from(frag_cnt)],
                size: 0,
                remaining: frag_cnt,
            }
        });
        if partial.fragments.len() != usize::from(frag_cnt) {
            return None;
        }
        if partial.fragments[frag_idx].is_some() {
            return None;
        }
        if partial
            .size
            .checked_add(body.len())
            .is_none_or(|s| s > MAX_PAYLOAD)
        {
            self.partial.remove(&key);
            return None;
        }
        partial.size += body.len();
        partial.fragments[frag_idx] = Some(body.to_vec());
        partial.remaining -= 1;
        if partial.remaining != 0 {
            return None;
        }
        let done = self.partial.remove(&key)?;
        let mut out = Vec::with_capacity(done.size);
        for frag in done.fragments.into_iter().flatten() {
            out.extend_from_slice(&frag);
        }
        Some((session_id, Bytes::from(out)))
    }
}

/// Shared client-side datagram demultiplexer attached lazily to an [`AdtpConnection`].
///
/// The background reader task holds only `datagram_rx` and the `sessions` map — never a
/// strong [`AdtpConnection`] handle — so dropping all user handles closes `cmd_tx` and shuts
/// down the underlying `ConnDriver` cleanly without reference cycles.
pub struct ClientDgramMux {
    next_session: AtomicU32,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
}

impl ClientDgramMux {
    pub(crate) fn spawn(datagram_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Bytes>>>) -> Arc<Self> {
        let sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let reader_sessions = Arc::clone(&sessions);
        tokio::spawn(async move {
            let mut rx = datagram_rx.lock().await;
            let mut assembler = FragmentAssembler::default();
            while let Some(frame) = rx.recv().await {
                if let Some((session_id, body)) = assembler.feed(frame) {
                    let tx = reader_sessions.lock().unwrap().get(&session_id).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.try_send(body);
                    }
                }
            }
            reader_sessions.lock().unwrap().clear();
        });
        Arc::new(Self {
            next_session: AtomicU32::new(1),
            sessions,
        })
    }

    pub(crate) fn open_session(&self, conn: AdtpConnection) -> DgramSession {
        let mut map = self.sessions.lock().unwrap();
        let session_id = loop {
            let id = next_session_id(&self.next_session);
            if !map.contains_key(&id) {
                break id;
            }
        };
        let (tx, rx) = mpsc::channel(SESSION_RX_QUEUE);
        map.insert(session_id, tx);
        DgramSession {
            conn,
            session_id,
            pkt_ids: Arc::new(AtomicU16::new(0)),
            guard: Arc::new(SessionGuard {
                session_id,
                sessions: Arc::clone(&self.sessions),
            }),
            rx,
        }
    }
}

/// One multiplexed, fragmented datagram session over an [`AdtpConnection`].
pub struct DgramSession {
    conn: AdtpConnection,
    session_id: u32,
    pkt_ids: Arc<AtomicU16>,
    guard: Arc<SessionGuard>,
    rx: mpsc::Receiver<Bytes>,
}

impl DgramSession {
    #[inline]
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    #[inline]
    pub fn connection(&self) -> &AdtpConnection {
        &self.conn
    }

    pub fn send(&self, payload: &[u8]) -> Result<()> {
        send_fragmented(
            &self.conn,
            self.session_id,
            || next_packet_id(&self.pkt_ids),
            payload,
        )
    }

    pub async fn recv(&mut self) -> Result<Bytes> {
        self.rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "datagram session closed".into(),
        })
    }

    /// Split into independent send and receive halves backed by the same session.
    pub fn split(self) -> (DgramSendHalf, DgramRecvHalf) {
        (
            DgramSendHalf {
                conn: self.conn,
                session_id: self.session_id,
                pkt_ids: self.pkt_ids,
                _guard: Arc::clone(&self.guard),
            },
            DgramRecvHalf {
                rx: self.rx,
                _guard: self.guard,
            },
        )
    }
}

struct SessionGuard {
    session_id: u32,
    sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.sessions.lock().unwrap().remove(&self.session_id);
    }
}

/// Send half of a split [`DgramSession`].
#[derive(Clone)]
pub struct DgramSendHalf {
    conn: AdtpConnection,
    session_id: u32,
    pkt_ids: Arc<AtomicU16>,
    _guard: Arc<SessionGuard>,
}

impl DgramSendHalf {
    #[inline]
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn send(&self, payload: &[u8]) -> Result<()> {
        send_fragmented(
            &self.conn,
            self.session_id,
            || next_packet_id(&self.pkt_ids),
            payload,
        )
    }
}

/// Receive half of a split [`DgramSession`].
pub struct DgramRecvHalf {
    rx: mpsc::Receiver<Bytes>,
    _guard: Arc<SessionGuard>,
}

impl DgramRecvHalf {
    pub async fn recv(&mut self) -> Result<Bytes> {
        self.rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "datagram session closed".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_frame(sid: u32, pid: u16, idx: u8, cnt: u8, body: &[u8]) -> Bytes {
        let mut b = BytesMut::with_capacity(HEADER_LEN + body.len());
        b.put_u32(sid);
        b.put_u16(pid);
        b.put_u8(idx);
        b.put_u8(cnt);
        b.extend_from_slice(body);
        b.freeze()
    }

    #[test]
    fn fast_path_single_fragment_returns_body() {
        let mut asm = FragmentAssembler::default();
        let frame = mk_frame(7, 1, 0, 1, b"hello-dgram");
        let (sid, body) = asm.feed(frame).unwrap();
        assert_eq!(sid, 7);
        assert_eq!(&body[..], b"hello-dgram");
        assert!(asm.partial.is_empty());
    }

    #[test]
    fn out_of_order_reassembly_and_duplicate_ignore() {
        let mut asm = FragmentAssembler::default();
        let f2 = mk_frame(3, 9, 2, 3, b"third");
        let f0 = mk_frame(3, 9, 0, 3, b"first-");
        let f1 = mk_frame(3, 9, 1, 3, b"second-");
        assert!(asm.feed(f2.clone()).is_none());
        assert!(asm.feed(f2).is_none());
        assert!(asm.feed(f0).is_none());
        let (sid, body) = asm.feed(f1).unwrap();
        assert_eq!(sid, 3);
        assert_eq!(&body[..], b"first-second-third");
        assert!(asm.partial.is_empty());
    }

    #[test]
    fn invalid_headers_are_dropped() {
        let mut asm = FragmentAssembler::default();
        assert!(asm.feed(Bytes::from_static(b"short")).is_none());
        assert!(asm.feed(mk_frame(0, 1, 0, 1, b"x")).is_none());
        assert!(asm.feed(mk_frame(1, 0, 0, 1, b"x")).is_none());
        assert!(asm.feed(mk_frame(1, 1, 0, 0, b"x")).is_none());
        assert!(asm.feed(mk_frame(1, 1, 2, 2, b"x")).is_none());
    }

    #[test]
    fn partial_table_evicts_oldest_when_full() {
        let mut asm = FragmentAssembler::default();
        for pid in 1..=(MAX_PARTIAL as u16) {
            assert!(asm.feed(mk_frame(1, pid, 0, 2, b"a")).is_none());
        }
        assert_eq!(asm.partial.len(), MAX_PARTIAL);
        let newest = (MAX_PARTIAL as u16) + 1;
        assert!(asm.feed(mk_frame(1, newest, 0, 2, b"head-")).is_none());
        assert_eq!(asm.partial.len(), MAX_PARTIAL);
        assert!(!asm.partial.contains_key(&(1, 1)));
        let (sid, body) = asm.feed(mk_frame(1, newest, 1, 2, b"tail")).unwrap();
        assert_eq!(sid, 1);
        assert_eq!(&body[..], b"head-tail");
        assert_eq!(asm.partial.len(), MAX_PARTIAL - 1);
    }
}
