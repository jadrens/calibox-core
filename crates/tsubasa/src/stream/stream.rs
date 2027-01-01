// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Reliable, ordered byte stream (`TsubasaStream`), chunked `ByteQueue`, and `RangeSet`.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::cc;

use super::conn::StreamConn;

pub const DEFAULT_STREAM_WINDOW: u64 = 8 << 20;
pub const DEFAULT_CONN_WINDOW: u64 = 32 << 20;
pub const WINDOW_STEP: u64 = 8;
const QUEUE_CHUNK: usize = 32 << 10;

/// Stream-level terminal error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamError {
    Closed,
    Reset,
}

impl StreamError {
    pub fn to_io(&self) -> io::Error {
        match self {
            Self::Closed => {
                io::Error::new(io::ErrorKind::ConnectionReset, "stream: connection closed")
            }
            Self::Reset => io::Error::new(io::ErrorKind::ConnectionReset, "stream: reset"),
        }
    }
}

/// Chunked FIFO byte queue (matching Go `byteQueue` with 32 KiB chunks).
#[derive(Debug, Default)]
pub struct ByteQueue {
    chunks: VecDeque<Vec<u8>>,
    head: usize,
    n: usize,
}

impl ByteQueue {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.n
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn push(&mut self, mut p: &[u8]) {
        self.n += p.len();
        while !p.is_empty() {
            if let Some(last) = self.chunks.back_mut() {
                let room = last.capacity().saturating_sub(last.len());
                if room > 0 {
                    let m = room.min(p.len());
                    last.extend_from_slice(&p[..m]);
                    p = &p[m..];
                    continue;
                }
            }
            let mut chunk = Vec::with_capacity(QUEUE_CHUNK);
            let m = QUEUE_CHUNK.min(p.len());
            chunk.extend_from_slice(&p[..m]);
            p = &p[m..];
            self.chunks.push_back(chunk);
        }
    }

    /// Appends `n` bytes starting at `off` from the front into `dst`.
    pub fn append_at(&self, dst: &mut Vec<u8>, mut off: usize, mut n: usize) {
        off += self.head;
        for c in &self.chunks {
            if n == 0 {
                break;
            }
            if off >= c.len() {
                off -= c.len();
                continue;
            }
            let m = (c.len() - off).min(n);
            dst.extend_from_slice(&c[off..off + m]);
            n -= m;
            off = 0;
        }
    }

    /// Drops `n` bytes from the front.
    pub fn discard(&mut self, mut n: usize) {
        if n > self.n {
            n = self.n;
        }
        self.n -= n;
        while n > 0 {
            let left = self.chunks[0].len() - self.head;
            if n < left {
                self.head += n;
                return;
            }
            n -= left;
            self.head = 0;
            self.chunks.pop_front();
        }
        if self.n == 0 {
            self.chunks.clear();
            self.head = 0;
        }
    }

    /// Reads up to `p.len()` bytes from the front into `p`.
    pub fn read(&mut self, p: &mut [u8]) -> usize {
        let m = p.len().min(self.n);
        if m == 0 {
            return 0;
        }
        let mut remaining = m;
        let mut out_off = 0;
        let mut off = self.head;
        for c in &self.chunks {
            if remaining == 0 {
                break;
            }
            let take = (c.len() - off).min(remaining);
            p[out_off..out_off + take].copy_from_slice(&c[off..off + take]);
            out_off += take;
            remaining -= take;
            off = 0;
        }
        self.discard(m);
        m
    }

    pub fn reset(&mut self) {
        self.chunks.clear();
        self.head = 0;
        self.n = 0;
    }
}

/// Half-open range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

/// Sorted, disjoint, non-adjacent half-open `u64` intervals `[start, end)`.
#[derive(Clone, Debug, Default)]
pub struct RangeSet {
    r: Vec<Span>,
    n: u64,
}

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    fn from(&self, v: u64) -> usize {
        self.r.partition_point(|s| s.end <= v)
    }

    pub fn add(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        let i = self.r.partition_point(|s| s.end < start);
        let mut j = i;
        let mut had = 0u64;
        while j < self.r.len() && self.r[j].start <= end {
            if self.r[j].start < start {
                start = self.r[j].start;
            }
            if self.r[j].end > end {
                end = self.r[j].end;
            }
            had += self.r[j].end - self.r[j].start;
            j += 1;
        }
        self.n += end - start - had;
        if j == i {
            self.r.insert(i, Span { start, end });
            return;
        }
        self.r[i] = Span { start, end };
        if j > i + 1 {
            self.r.drain(i + 1..j);
        }
    }

    pub fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let i = self.from(start);
        if i == self.r.len() || self.r[i].start >= end {
            return;
        }
        let mut j = i;
        let mut had = 0u64;
        while j < self.r.len() && self.r[j].start < end {
            had += self.r[j].end - self.r[j].start;
            j += 1;
        }
        let mut keep = [Span { start: 0, end: 0 }; 2];
        let mut k = 0usize;
        if self.r[i].start < start {
            keep[k] = Span {
                start: self.r[i].start,
                end: start,
            };
            k += 1;
        }
        if self.r[j - 1].end > end {
            keep[k] = Span {
                start: end,
                end: self.r[j - 1].end,
            };
            k += 1;
        }
        for s in &keep[..k] {
            had -= s.end - s.start;
        }
        self.n -= had;
        let removed_count = j - i;
        if k == removed_count {
            self.r[i..j].copy_from_slice(&keep[..k]);
        } else if k < removed_count {
            self.r[i..i + k].copy_from_slice(&keep[..k]);
            self.r.drain(i + k..j);
        } else {
            self.r[i] = keep[0];
            self.r.insert(i + 1, keep[1]);
        }
    }

    pub fn contains(&self, v: u64) -> bool {
        let i = self.from(v);
        i < self.r.len() && self.r[i].start <= v
    }

    pub fn covers(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        let i = self.from(start);
        i < self.r.len() && self.r[i].start <= start && end <= self.r[i].end
    }

    pub fn prefix_end(&self, from: u64) -> u64 {
        let i = self.from(from);
        if i < self.r.len() && self.r[i].start <= from {
            self.r[i].end
        } else {
            from
        }
    }

    pub fn overlapping(&self, start: u64, end: u64) -> &[Span] {
        if start >= end {
            return &[];
        }
        let i = self.from(start);
        let mut j = i;
        while j < self.r.len() && self.r[j].start < end {
            j += 1;
        }
        &self.r[i..j]
    }

    pub fn first(&self) -> Option<Span> {
        self.r.first().copied()
    }

    pub fn trim_below(&mut self, v: u64) {
        self.remove(0, v);
    }

    pub fn keep_newest(&mut self, n: usize) {
        if self.r.len() > n {
            let drop_n = self.r.len() - n;
            for s in &self.r[..drop_n] {
                self.n -= s.end - s.start;
            }
            self.r.drain(..drop_n);
        }
    }

    pub fn size(&self) -> u64 {
        self.n
    }
}

/// Out-of-order received stream segment kept behind a gap.
pub struct Segment {
    pub off: u64,
    pub b: Vec<u8>,
}

/// Mutable state of one stream.
///
/// Lock ordering: ALWAYS acquire `conn.shared` before `stream.state`, never the reverse.
pub struct StreamState {
    pub addr: String,
    pub accepted: bool,

    // Sending
    pub send_q: ByteQueue,
    pub send_next: u64,
    pub unacked: u64,
    pub write_closed: bool,
    pub fin_sent: bool,
    pub fin_acked: bool,
    pub fed: bool,
    pub peer_max: u64,
    pub peer_told: bool,
    pub heard_at: u64,
    pub open_sent: bool,
    pub open_acked: bool,

    // Receiving
    pub read_q: ByteQueue,
    pub read_closed: bool,
    pub consumed: u64,
    pub recv_next: u64,
    pub recv_high: u64,
    pub recv_max: u64,
    pub said: u64,
    pub step: u64,
    pub pace: u64,
    pub took: u64,
    pub took_at: Option<Instant>,
    pub segs: VecDeque<Segment>,
    pub fin_recv: bool,
    pub recv_fin_off: u64,

    // Reset & error
    pub reset_sent: bool,
    pub reset_recv: bool,
    pub reset_acked: bool,
    pub want_reset: bool,
    pub reset_code: u8,
    pub err: Option<StreamError>,

    // Datagrams
    pub dg_in: VecDeque<Vec<u8>>,

    // Wakers
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    pub dg_waker: Option<Waker>,

    // Cached config limits
    pub stream_window: u64,
    /// How far the window grows for a reader that keeps up.
    pub stream_top: u64,
    pub send_buffer: usize,
}

impl StreamState {
    pub fn new(
        addr: String,
        peer_window: u64,
        stream_window: u64,
        stream_top: u64,
        conn_window: u64,
        send_buffer: usize,
    ) -> Self {
        Self {
            addr,
            accepted: false,
            send_q: ByteQueue::new(),
            send_next: 0,
            unacked: 0,
            write_closed: false,
            fin_sent: false,
            fin_acked: false,
            fed: false,
            peer_max: peer_window,
            peer_told: false,
            heard_at: 0,
            open_sent: false,
            open_acked: false,
            read_q: ByteQueue::new(),
            read_closed: false,
            consumed: 0,
            recv_next: 0,
            recv_high: 0,
            recv_max: stream_window,
            said: 0,
            step: (conn_window / WINDOW_STEP).max(1),
            pace: 0,
            took: 0,
            took_at: None,
            segs: VecDeque::new(),
            fin_recv: false,
            recv_fin_off: 0,
            reset_sent: false,
            reset_recv: false,
            reset_acked: false,
            want_reset: false,
            reset_code: 0,
            err: None,
            dg_in: VecDeque::new(),
            read_waker: None,
            write_waker: None,
            dg_waker: None,
            stream_window,
            stream_top,
            send_buffer,
        }
    }

    pub fn wake_read(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }

    pub fn wake_write(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }

    pub fn wake_dg(&mut self) {
        if let Some(w) = self.dg_waker.take() {
            w.wake();
        }
    }

    pub fn wake_all(&mut self) {
        self.wake_read();
        self.wake_write();
        self.wake_dg();
    }

    pub fn fin_off(&self) -> u64 {
        self.send_next + self.send_q.len() as u64
    }

    pub fn has_sendable(&self, local: bool, left: u64) -> bool {
        if self.reset_sent || self.reset_recv {
            return false;
        }
        if local && !self.open_sent {
            return true;
        }
        let fin_off = self.fin_off();
        if self.send_next < fin_off && self.send_next < self.send_limit(left) {
            return true;
        }
        self.write_closed && !self.fin_sent && self.send_next == fin_off
    }

    /// Sender fairness limit: prevents paused/slow streams from monopolizing
    /// connection credit (at most 1/4 of remaining connection window since last MAXDATA).
    pub fn send_limit(&self, left: u64) -> u64 {
        let fair = self
            .heard_at
            .saturating_add(left.saturating_add(self.send_next.saturating_sub(self.heard_at)) / 4);
        self.peer_max
            .min(self.send_next.saturating_add(left))
            .min(fair)
    }

    pub fn take_bytes(&mut self, b: &mut Vec<u8>, n: u64) {
        self.send_q.append_at(b, 0, n as usize);
        self.send_q.discard(n as usize);
        self.send_next += n;
        self.unacked += n;
    }

    pub fn write_off(&mut self) {
        self.consumed = self.consumed.max(self.recv_high);
        self.segs.clear();
    }

    pub fn recv_limit(&self, max_packet: usize) -> u64 {
        self.consumed
            .saturating_add(self.window(max_packet))
            .saturating_add(self.recv_high.saturating_sub(self.recv_next))
    }

    /// Dynamic per-stream receive window: `4 * reader_rate * rtt` (+ step margin),
    /// clamped to `[first_flight, stream_top]`.
    pub fn window(&self, max_packet: usize) -> u64 {
        if self.took_at.is_none() {
            return self.stream_window;
        }
        let mut w = self.pace.saturating_mul(4);
        w = w.saturating_add(w / (WINDOW_STEP - 1));
        let floor = (cc::FIRST_WINDOW as u64).saturating_mul(max_packet as u64);
        w.max(floor).min(self.stream_top)
    }

    pub fn reader_pace(&mut self, now: Instant, rtt: Duration) {
        if rtt.is_zero() {
            return;
        }
        let Some(took_at) = self.took_at else {
            // What the window that it began with is right for.
            self.pace = self.stream_window / (4 * WINDOW_STEP) * (WINDOW_STEP - 1);
            self.took = self.consumed;
            self.took_at = Some(now);
            return;
        };
        let elapsed_ns = now.saturating_duration_since(took_at).as_nanos();
        let rtt_ns = rtt.as_nanos();
        if rtt_ns == 0 {
            return;
        }
        let trips = (elapsed_ns / rtt_ns) as u64;
        if trips == 0 {
            return;
        }
        let read_delta = self.consumed.saturating_sub(self.took);
        let rate = read_delta / trips;
        let decayed = self.pace >> trips.min(63);
        self.pace = rate.max(decayed);
        self.took = self.consumed;
        self.took_at = Some(now);
    }

    pub fn keep_segment(&mut self, off: u64, data: &[u8]) {
        let i = self.segs.partition_point(|s| s.off < off);
        if i < self.segs.len() && self.segs[i].off == off {
            if self.segs[i].b.len() < data.len() {
                self.segs[i].b = data.to_vec();
            }
            return;
        }
        self.segs.insert(
            i,
            Segment {
                off,
                b: data.to_vec(),
            },
        );
    }

    pub fn deliver(&mut self, b: &[u8]) {
        if self.read_closed {
            self.consumed += b.len() as u64;
        } else {
            self.read_q.push(b);
        }
        self.recv_next += b.len() as u64;
    }

    pub fn finished(&self) -> bool {
        if self.reset_recv || (self.reset_sent && self.reset_acked) {
            return true;
        }
        let send_done =
            self.write_closed && self.fin_acked && self.send_q.is_empty() && self.unacked == 0;
        let recv_done = self.fin_recv
            && self.recv_next >= self.recv_fin_off
            && (self.read_closed || self.read_q.is_empty());
        send_done && recv_done
    }

    pub fn fail(&mut self, err: StreamError) {
        if self.err.is_none() {
            self.err = Some(err);
        }
        self.wake_all();
    }
}

/// Shared interior handle for a stream, held by both `StreamConn` and `TsubasaStream`.
pub struct StreamInner {
    pub id: u64,
    pub local: bool,
    pub addr_cached: String,
    pub state: Mutex<StreamState>,
}

impl StreamInner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        local: bool,
        addr: String,
        peer_window: u64,
        stream_window: u64,
        stream_top: u64,
        conn_window: u64,
        send_buffer: usize,
    ) -> Self {
        Self {
            id,
            local,
            addr_cached: addr.clone(),
            state: Mutex::new(StreamState::new(
                addr,
                peer_window,
                stream_window,
                stream_top,
                conn_window,
                send_buffer,
            )),
        }
    }

    pub fn fail(&self, err: StreamError) {
        self.state.lock().fail(err);
    }

    /// Stores an incoming datagram; returns true if an older unread datagram was dropped.
    pub fn push_datagram(&self, data: Vec<u8>) -> bool {
        let mut s = self.state.lock();
        if s.reset_recv || s.reset_sent || s.read_closed {
            return false;
        }
        let mut overrun = false;
        if s.dg_in.len() >= super::datagram::MAX_DATAGRAMS_IN {
            s.dg_in.pop_front();
            overrun = true;
        }
        s.dg_in.push_back(data);
        s.wake_dg();
        overrun
    }
}

/// One reliable, ordered bidirectional stream over a [`StreamConn`].
///
/// Implements `tokio::io::AsyncRead + AsyncWrite + Send + Unpin`.
pub struct TsubasaStream {
    pub(crate) conn: Arc<StreamConn>,
    pub(crate) inner: Arc<StreamInner>,
    addr: String,
}

impl TsubasaStream {
    pub(crate) fn new(conn: Arc<StreamConn>, inner: Arc<StreamInner>, addr: String) -> Self {
        Self { conn, inner, addr }
    }

    /// Stream identifier within the connection (odd = client, even = server).
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Target address requested when the stream was opened.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Aborts the stream in both directions with the given reset code.
    pub fn reset(&self, code: u8) {
        {
            let mut s = self.inner.state.lock();
            if !s.reset_sent && !s.reset_recv {
                s.want_reset = true;
                s.reset_code = code;
            }
            if s.err.is_none() {
                s.err = Some(StreamError::Reset);
            }
            s.wake_all();
        }
        self.conn.wake();
    }

    /// Queues an unreliable datagram to be sent once in one packet on this stream.
    pub fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        super::datagram::send_datagram(&self.conn, &self.inner, data)
    }

    /// Waits for and returns the next unreliable datagram received on this stream.
    pub async fn read_datagram(&self) -> io::Result<Vec<u8>> {
        super::datagram::read_datagram(&self.inner).await
    }
}

impl Drop for TsubasaStream {
    fn drop(&mut self) {
        {
            let mut s = self.inner.state.lock();
            s.write_closed = true;
            s.read_closed = true;
            if !s.reset_recv && !s.reset_sent {
                s.consumed += s.read_q.len() as u64;
            }
            s.read_q.reset();
            s.wake_all();
        }
        self.conn.wake();
    }
}

impl AsyncRead for TsubasaStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let need_wake;
        {
            let mut s = self.inner.state.lock();
            if !s.read_q.is_empty() {
                let space = buf.initialize_unfilled();
                let n = s.read_q.read(space);
                buf.advance(n);
                if !s.reset_recv && !s.reset_sent {
                    s.consumed += n as u64;
                }
                let max_pkt = self.conn.max_packet();
                let limit = s.recv_limit(max_pkt);
                need_wake = limit >= s.recv_max.saturating_add(s.window(max_pkt) / WINDOW_STEP)
                    || s.consumed >= s.said.saturating_add(s.step);
                drop(s);
                if need_wake {
                    self.conn.wake();
                }
                return Poll::Ready(Ok(()));
            }
            if s.fin_recv && s.recv_next >= s.recv_fin_off {
                return Poll::Ready(Ok(()));
            }
            if let Some(err) = &s.err {
                return Poll::Ready(Err(err.to_io()));
            }
            if s.read_closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "stream: closed",
                )));
            }
            s.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl AsyncWrite for TsubasaStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let had;
        let take;
        {
            let mut s = self.inner.state.lock();
            if let Some(err) = &s.err {
                return Poll::Ready(Err(err.to_io()));
            }
            if s.write_closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream: write closed",
                )));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if s.send_q.len() >= s.send_buffer {
                s.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            had = s.send_q.len();
            take = (s.send_buffer - had).min(buf.len());
            s.send_q.push(&buf[..take]);
        }
        if had == 0 {
            self.conn.wake();
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut s = self.inner.state.lock();
            s.write_closed = true;
            s.wake_write();
        }
        self.conn.wake();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_queue_push_read_discard() {
        let mut q = ByteQueue::new();
        assert!(q.is_empty());

        let data: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        q.push(&data[..12345]);
        q.push(&data[12345..]);
        assert_eq!(q.len(), data.len());

        let mut peek = Vec::new();
        q.append_at(&mut peek, 50_000, 100);
        assert_eq!(&peek[..], &data[50_000..50_100]);

        let mut out = vec![0u8; data.len()];
        let mut off = 0;
        while off < out.len() {
            let chunk = (off % 777 + 1).min(out.len() - off);
            let n = q.read(&mut out[off..off + chunk]);
            assert_eq!(n, chunk);
            off += n;
        }
        assert_eq!(out, data);
        assert!(q.is_empty());
    }

    #[test]
    fn range_set_operations() {
        let mut rs = RangeSet::new();
        rs.add(10, 20);
        rs.add(25, 30);
        assert_eq!(rs.size(), 15);
        assert!(rs.contains(10));
        assert!(!rs.contains(20));
        assert!(rs.covers(12, 19));
        assert!(!rs.covers(12, 22));

        // Merge across gap
        rs.add(20, 25);
        assert_eq!(rs.size(), 20);
        assert_eq!(rs.prefix_end(10), 30);

        // Cut a hole in the middle
        rs.remove(15, 22);
        assert_eq!(rs.size(), 13);
        assert_eq!(
            rs.overlapping(14, 23),
            &[Span { start: 10, end: 15 }, Span { start: 22, end: 30 }]
        );

        // Trim and keep_newest
        rs.add(40, 50);
        rs.trim_below(12);
        assert_eq!(rs.first(), Some(Span { start: 12, end: 15 }));
        rs.keep_newest(2);
        assert_eq!(rs.first(), Some(Span { start: 22, end: 30 }));
        assert_eq!(rs.size(), 18);
    }
}
