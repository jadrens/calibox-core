//! ADTP v1 stream multiplexing (`AdtpStream` + `StreamMuxer`):
//! - Implements `AsyncRead + AsyncWrite + Send + Unpin`
//! - Independent half-close (`poll_shutdown` sends only substream `FIN`)
//! - Immediate tail-packet flush on `poll_flush`
//! - Two-level flow-control backpressure (per-stream + connection-level) without HoL blocking
//! - Deficit Round-Robin (DRR) scheduling across ready streams

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use crate::early::EarlyGate;
use crate::wire::Frame;

/// `error_code` carried by the `STOP_SENDING` a dropped handle emits for an unfinished stream.
pub const STREAM_ERR_CANCELLED: u64 = 1;
/// `error_code` carried by `STREAM_RESET`/`STOP_SENDING` for a stream refused by `max_streams`.
pub const STREAM_ERR_REFUSED: u64 = 2;
/// `Close` error code used when the peer ignores the advertised `max_streams` outright.
pub const CONN_ERR_STREAM_LIMIT: u64 = 3;

/// Zero-copy byte queue backed by immutable `Bytes` chunks plus a pooled write tail.
#[derive(Default)]
pub struct ChunkQueue {
    chunks: VecDeque<Bytes>,
    tail: BytesMut,
    len: usize,
}

impl ChunkQueue {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.chunks.clear();
        self.tail.clear();
        self.len = 0;
    }

    #[inline]
    fn flush_tail(&mut self) {
        if !self.tail.is_empty() {
            self.chunks.push_back(self.tail.split().freeze());
        }
    }

    #[inline]
    pub fn push_bytes(&mut self, b: Bytes) {
        if b.is_empty() {
            return;
        }
        self.flush_tail();
        self.len += b.len();
        self.chunks.push_back(b);
    }

    #[inline]
    pub fn push_slice(&mut self, s: &[u8]) {
        if s.is_empty() {
            return;
        }
        let avail = self.tail.capacity() - self.tail.len();
        if avail < s.len() {
            self.tail.reserve(65_536.max(s.len()));
        }
        self.tail.extend_from_slice(s);
        self.len += s.len();
    }

    pub fn pop_bytes(&mut self, n: usize) -> Bytes {
        let take = n.min(self.len);
        if take == 0 {
            return Bytes::new();
        }
        if self.chunks.is_empty() {
            self.flush_tail();
        }
        if let Some(front) = self.chunks.front_mut()
            && front.len() >= take
        {
            let out = front.split_to(take);
            if front.is_empty() {
                self.chunks.pop_front();
            }
            self.len -= take;
            return out;
        }
        self.flush_tail();
        let mut out = BytesMut::with_capacity(take);
        let mut rem = take;
        while rem > 0 {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            let part = rem.min(front.len());
            out.extend_from_slice(&front[..part]);
            if part == front.len() {
                self.chunks.pop_front();
            } else {
                let _ = front.split_to(part);
            }
            rem -= part;
        }
        self.len -= take - rem;
        out.freeze()
    }

    pub fn read_into(&mut self, dst: &mut ReadBuf<'_>) -> usize {
        let limit = dst.remaining().min(self.len);
        if limit == 0 {
            return 0;
        }
        let mut copied = 0usize;
        while copied < limit {
            if let Some(front) = self.chunks.front_mut() {
                let part = (limit - copied).min(front.len());
                dst.put_slice(&front[..part]);
                if part == front.len() {
                    self.chunks.pop_front();
                } else {
                    let _ = front.split_to(part);
                }
                copied += part;
            } else {
                let part = (limit - copied).min(self.tail.len());
                if part == 0 {
                    break;
                }
                dst.put_slice(&self.tail[..part]);
                let _ = self.tail.split_to(part);
                copied += part;
            }
        }
        self.len -= copied;
        copied
    }

    #[cfg(test)]
    pub fn drain_to_vec(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        while let Some(c) = self.chunks.pop_front() {
            out.extend_from_slice(&c);
        }
        if !self.tail.is_empty() {
            out.extend_from_slice(&self.tail);
            self.tail.clear();
        }
        self.len = 0;
        out
    }
}

/// Internal per-stream state shared between `AdtpStream` handle and `StreamMuxer`.
pub struct StreamState {
    pub stream_id: u64,
    // Receive side
    pub recv_buf: ChunkQueue,
    pub reorder: BTreeMap<u64, Bytes>,
    pub recv_next_offset: u64,
    pub recv_consumed: u64,
    pub recv_window: u64,
    pub max_recv_window: u64,
    pub recv_max_offset: u64,
    pub recv_fin_offset: Option<u64>,
    /// Highest stream offset the peer has been seen to use (what its connection-level
    /// flow-control accounting has charged for this stream).
    pub recv_highwater: u64,
    /// Peer aborted its send direction with `STREAM_RESET`; no more data will be accepted.
    pub recv_reset: bool,
    /// Window to offer next, as far as there is room for it.
    wanted_window: Option<u64>,
    /// Least window to want, as far as the connection is roomy.
    opening_window: u64,
    /// When a window was offered last.
    offered_at: Instant,
    /// `STOP_SENDING` owed to the peer (handle dropped before the peer finished sending).
    pub pending_stop_sending: Option<u64>,
    /// `STREAM_RESET { error_code, final_size }` owed to the peer.
    pub pending_reset: Option<(u64, u64)>,
    pub read_waker: Option<Waker>,
    // Send side
    pub send_buf: ChunkQueue,
    pub send_buf_limit: usize,
    pub send_next_offset: u64,
    pub send_peer_max_offset: u64,
    pub send_fin_requested: bool,
    pub send_fin_sent: bool,
    pub flush_requested: bool,
    /// May be sent before the handshake is complete, see `EarlyGate`.
    pub early: bool,
    /// Peer sent `STOP_SENDING`: the send direction was aborted with this error code.
    pub send_stopped: Option<u64>,
    pub write_waker: Option<Waker>,
    // Lifecycle
    pub reset_error: Option<u64>,
    pub conn_closed: bool,
    /// Why, for the error that readers and writers get.
    pub close_reason: &'static str,
    pub handle_dropped: bool,
    pub deficit: usize,
}

impl StreamState {
    pub fn new(stream_id: u64, local_stream_window: u64, peer_stream_window: u64) -> Self {
        let local_win = local_stream_window.max(16 * 1024);
        let max_local_win = if local_win >= 1024 * 1024 {
            local_win.saturating_mul(32).min(32 * 1024 * 1024)
        } else {
            local_win.saturating_mul(4).min(8 * 1024 * 1024)
        }
        .max(local_win);
        let send_limit = (peer_stream_window as usize).clamp(32 * 1024, 32 * 1024 * 1024);
        Self {
            stream_id,
            recv_buf: ChunkQueue::new(),
            reorder: BTreeMap::new(),
            recv_next_offset: 0,
            recv_consumed: 0,
            recv_window: local_win,
            max_recv_window: max_local_win,
            recv_max_offset: local_win,
            recv_fin_offset: None,
            recv_highwater: 0,
            recv_reset: false,
            wanted_window: None,
            opening_window: 0,
            offered_at: Instant::now(),
            pending_stop_sending: None,
            pending_reset: None,
            read_waker: None,
            send_buf: ChunkQueue::new(),
            send_buf_limit: send_limit,
            send_next_offset: 0,
            send_peer_max_offset: peer_stream_window.max(16 * 1024),
            send_fin_requested: false,
            send_fin_sent: false,
            flush_requested: false,
            early: false,
            send_stopped: None,
            write_waker: None,
            reset_error: None,
            conn_closed: false,
            close_reason: "",
            handle_dropped: false,
            deficit: 0,
        }
    }

    pub fn is_recv_eof(&self) -> bool {
        self.recv_fin_offset
            .is_some_and(|fin| self.recv_next_offset >= fin)
            && self.recv_buf.is_empty()
    }

    /// The peer's send direction is finished: every byte up to FIN was seen (and read or
    /// discarded), or the peer reset the stream after the local handle was dropped.
    fn is_recv_finished(&self) -> bool {
        self.is_recv_eof() || (self.recv_reset && self.handle_dropped)
    }

    /// A stream whose handle was dropped is kept until the peer's send direction is finished
    /// too: its state is the only record of how many bytes the peer charged against the
    /// connection-level window, so reclaiming it earlier would leak that window.
    pub fn is_fully_closed(&self) -> bool {
        self.conn_closed
            || self.reset_error.is_some()
            || (self.is_recv_finished() && self.send_buf.is_empty() && self.send_fin_sent)
    }

    /// What the peer may have on its way or waiting here that nobody has read. Of a stream that
    /// has been quiet for long only what did arrive counts, or idle ones would take all.
    fn held(&self, now: Instant) -> u64 {
        if self.handle_dropped || self.conn_closed || self.reset_error.is_some() {
            return 0;
        }
        let quiet = now.saturating_duration_since(self.offered_at) > QUIET_STREAM;
        let end = if quiet {
            self.recv_highwater
        } else {
            self.recv_max_offset
        };
        end.saturating_sub(self.recv_consumed)
    }

    fn want_more(&mut self) {
        self.wanted_window = Some((self.recv_window * 2).max(self.opening_window));
    }

    /// Offer the window that is wanted, but no more than `most`. Returns the new limit.
    fn offer_window(&mut self, most: u64, now: Instant) -> Option<u64> {
        let wanted = self.wanted_window.take()?;
        self.recv_window = wanted.min(most).min(self.max_recv_window);
        let limit = self.recv_consumed.saturating_add(self.recv_window);
        if limit <= self.recv_max_offset {
            return None;
        }
        self.offered_at = now;
        self.recv_max_offset = limit;
        Some(limit)
    }

    fn has_pending_control(&self) -> bool {
        self.wanted_window.is_some()
            || self.pending_stop_sending.is_some()
            || self.pending_reset.is_some()
    }

    /// Deliver an incoming `STREAM` frame (may arrive out of order).
    /// Returns `(newly_assembled_bytes, auto_discarded_conn_bytes)`:
    /// - `newly_assembled_bytes`: contiguous bytes buffered into `recv_buf` for `poll_read`.
    /// - `auto_discarded_conn_bytes`: duplicate-free byte high-water advance when `handle_dropped`
    ///   is true so connection-level `conn_recv_consumed` never leaks or deadlocks other streams.
    pub fn on_incoming_data(&mut self, offset: u64, fin: bool, data: Bytes) -> (usize, u64) {
        let (added, discarded, _) = self.on_incoming_data_limited(offset, fin, data, u64::MAX);
        (added, discarded)
    }

    /// Like [`Self::on_incoming_data`], additionally enforcing the connection-level receive
    /// window: the stream's high-water mark may grow by at most `conn_budget` bytes, anything
    /// beyond is dropped. Returns `(newly_assembled, auto_discarded, highwater_growth)`.
    pub fn on_incoming_data_limited(
        &mut self,
        offset: u64,
        fin: bool,
        mut data: Bytes,
        conn_budget: u64,
    ) -> (usize, u64, u64) {
        if self.recv_reset {
            return (0, 0, 0);
        }
        let conn_cap = self.recv_highwater.saturating_add(conn_budget);
        let prev_highwater = self.recv_highwater;
        if self.handle_dropped {
            let cap = match self.recv_fin_offset {
                Some(fin_end) => self.recv_max_offset.min(fin_end),
                None => self.recv_max_offset,
            }
            .min(conn_cap);
            if fin && self.recv_fin_offset.is_none() {
                let fin_end = offset.saturating_add(data.len() as u64);
                if fin_end >= self.recv_consumed && fin_end <= cap {
                    self.recv_fin_offset = Some(fin_end);
                }
            }
            let eff_cap = match self.recv_fin_offset {
                Some(fin_end) => cap.min(fin_end),
                None => cap,
            };
            let end = offset.saturating_add(data.len() as u64).min(eff_cap);
            let discarded = end.saturating_sub(self.recv_consumed);
            if discarded > 0 {
                self.recv_consumed = end;
                self.recv_next_offset = end;
            }
            self.recv_highwater = self.recv_highwater.max(end);
            return (0, discarded, self.recv_highwater - prev_highwater);
        }

        if fin && self.recv_fin_offset.is_none() {
            let fin_end = offset.saturating_add(data.len() as u64);
            let max_buffered = self
                .reorder
                .iter()
                .map(|(o, b)| o.saturating_add(b.len() as u64))
                .max()
                .unwrap_or(0);
            let floor = self.recv_next_offset.max(max_buffered);
            // Only lock in FIN when it does not truncate already-delivered or buffered bytes
            // and lies within the advertised receive window.
            if fin_end >= floor && fin_end <= self.recv_max_offset.min(conn_cap) {
                self.recv_fin_offset = Some(fin_end);
            }
        }

        // Enforce receive flow-control window and final FIN offset bounds so out-of-window
        // or post-FIN segments cannot cause unbounded `reorder` memory growth.
        if !data.is_empty() {
            let cap = match self.recv_fin_offset {
                Some(fin_end) => self.recv_max_offset.min(fin_end),
                None => self.recv_max_offset,
            }
            .min(conn_cap);
            if offset >= cap {
                data = Bytes::new();
            } else {
                let max_len = (cap - offset) as usize;
                if data.len() > max_len {
                    data = data.slice(..max_len);
                }
            }
        }

        let mut added = 0usize;
        if !data.is_empty() {
            let end = offset.saturating_add(data.len() as u64);
            self.recv_highwater = self.recv_highwater.max(end);
            if end > self.recv_next_offset {
                if offset <= self.recv_next_offset {
                    let skip = (self.recv_next_offset - offset) as usize;
                    let chunk = data.slice(skip..);
                    let chunk_len = chunk.len();
                    self.recv_buf.push_bytes(chunk);
                    self.recv_next_offset += chunk_len as u64;
                    added += chunk_len;
                } else {
                    self.reorder
                        .entry(offset)
                        .and_modify(|existing| {
                            if data.len() > existing.len() {
                                *existing = data.clone();
                            }
                        })
                        .or_insert(data);
                }
            }
        }

        // Drain any contiguous segments from reorder map.
        while let Some((&seg_off, _)) = self.reorder.first_key_value() {
            if seg_off > self.recv_next_offset {
                break;
            }
            let seg = self.reorder.remove(&seg_off).unwrap();
            let seg_end = seg_off.saturating_add(seg.len() as u64);
            if seg_end > self.recv_next_offset {
                let skip = (self.recv_next_offset - seg_off) as usize;
                let chunk = seg.slice(skip..);
                let chunk_len = chunk.len();
                self.recv_buf.push_bytes(chunk);
                self.recv_next_offset += chunk_len as u64;
                added += chunk_len;
            }
        }

        if !self.handle_dropped
            && !self.reorder.is_empty()
            && self.recv_buf.len() <= 128 * 1024
            && self.max_recv_window >= 8 * 1024 * 1024
        {
            let avail_headroom = self.recv_max_offset.saturating_sub(self.recv_highwater);
            if avail_headroom <= self.recv_window / 2 {
                self.want_more();
            }
        }

        if (added > 0 || self.is_recv_eof())
            && let Some(w) = self.read_waker.take()
        {
            w.wake();
        }
        (added, 0, self.recv_highwater - prev_highwater)
    }

    /// Apply a peer `STREAM_RESET`: the peer's send direction ends at `final_size`.
    /// Returns `(highwater_growth, conn_bytes_to_credit)`; the credit covers every byte the
    /// peer charged to the connection window that will never reach `poll_read`.
    pub fn on_peer_reset(
        &mut self,
        error_code: u64,
        final_size: u64,
        conn_budget: u64,
    ) -> (u64, u64) {
        let fin_reached = self
            .recv_fin_offset
            .is_some_and(|fin| self.recv_next_offset >= fin);
        if self.recv_reset || fin_reached {
            return (0, 0);
        }
        let cap = self
            .recv_max_offset
            .min(self.recv_highwater.saturating_add(conn_budget));
        let target = final_size.min(cap).max(self.recv_highwater);
        let growth = target - self.recv_highwater;
        let credit = target.saturating_sub(self.recv_next_offset);
        self.recv_highwater = target;
        self.recv_reset = true;
        self.reorder.clear();
        self.pending_stop_sending = None;
        if self.handle_dropped {
            // The local send direction keeps draining gracefully.
            self.recv_next_offset = target;
            self.recv_consumed = target;
        } else {
            self.reset_error = Some(error_code);
            if let Some(w) = self.read_waker.take() {
                w.wake();
            }
            if let Some(w) = self.write_waker.take() {
                w.wake();
            }
        }
        (growth, credit)
    }

    /// Apply a peer `STOP_SENDING`: abort the local send direction and owe the peer a
    /// `STREAM_RESET` carrying the final size. Returns `true` if a reset was queued.
    pub fn on_peer_stop_sending(&mut self, error_code: u64) -> bool {
        if self.send_fin_sent || self.send_stopped.is_some() || self.reset_error.is_some() {
            return false;
        }
        self.send_buf.clear();
        self.send_stopped = Some(error_code);
        self.send_fin_requested = true;
        self.send_fin_sent = true;
        self.pending_reset = Some((error_code, self.send_next_offset));
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        true
    }

    /// How many bytes this stream can currently emit under peer's stream-level flow-control window.
    pub fn sendable_bytes(&self) -> usize {
        let peer_avail = self
            .send_peer_max_offset
            .saturating_sub(self.send_next_offset) as usize;
        self.send_buf.len().min(peer_avail)
    }

    pub fn has_pending_fin(&self) -> bool {
        self.send_fin_requested && !self.send_fin_sent && self.send_buf.is_empty()
    }
}

/// Producers hold the stream lock while publishing an empty -> ready transition.
/// The engine never holds the staging lock while taking a stream lock.
#[derive(Default)]
struct ReadyStreams {
    staged: Mutex<VecDeque<u64>>,
    has_staged: AtomicBool,
    control_dirty: AtomicBool,
}

impl ReadyStreams {
    fn stage(&self, id: u64) {
        let mut staged = self.staged.lock().unwrap();
        staged.push_back(id);
        self.has_staged.store(true, Ordering::Release);
    }

    fn drain_into(&self, queue: &mut VecDeque<u64>) {
        if self.has_staged.load(Ordering::Acquire) {
            let mut staged = self.staged.lock().unwrap();
            queue.append(&mut staged);
            self.has_staged.store(false, Ordering::Release);
        }
    }
}

/// Public multiplexed bidirectional ADTP stream (`AsyncRead + AsyncWrite + Send + Unpin`).
pub struct AdtpStream {
    stream_id: u64,
    state: Arc<Mutex<StreamState>>,
    ready: Arc<ReadyStreams>,
    tx_notify: Arc<Notify>,
    conn_recv_consumed: Arc<AtomicU64>,
    conn_recv_update_threshold: Arc<AtomicU64>,
    lease: Option<Lease>,
}

/// Counts a stream on its connection for as long as it is alive.
pub(crate) struct Lease(Arc<AtomicUsize>);

impl Lease {
    pub(crate) fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter.clone())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AdtpStream {
    fn new(
        stream_id: u64,
        ready: Arc<ReadyStreams>,
        state: Arc<Mutex<StreamState>>,
        tx_notify: Arc<Notify>,
        conn_recv_consumed: Arc<AtomicU64>,
        conn_recv_update_threshold: Arc<AtomicU64>,
    ) -> Self {
        Self {
            stream_id,
            ready,
            state,
            tx_notify,
            conn_recv_consumed,
            conn_recv_update_threshold,
            lease: None,
        }
    }

    pub(crate) fn hold(&mut self, lease: Lease) {
        self.lease = Some(lease);
    }

    /// Decides later whether the first data can go out with the handshake of the connection.
    pub fn early_gate(&self) -> EarlyGate {
        EarlyGate::new(self.state.clone())
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

impl Drop for AdtpStream {
    fn drop(&mut self) {
        let mut should_notify = false;
        if let Ok(mut st) = self.state.lock() {
            st.handle_dropped = true;
            st.read_waker = None;
            st.write_waker = None;
            let max_reo = st
                .reorder
                .iter()
                .map(|(o, b)| o.saturating_add(b.len() as u64))
                .max()
                .unwrap_or(0);
            let max_seen = st.recv_next_offset.max(max_reo);
            let unconsumed = max_seen.saturating_sub(st.recv_consumed);
            st.recv_buf.clear();
            st.reorder.clear();
            st.recv_consumed = max_seen;
            st.recv_next_offset = max_seen;
            if unconsumed > 0 {
                let prev = self
                    .conn_recv_consumed
                    .fetch_add(unconsumed, Ordering::Relaxed);
                if prev.saturating_add(unconsumed)
                    >= self.conn_recv_update_threshold.load(Ordering::Relaxed)
                {
                    should_notify = true;
                }
            }
            if !st.conn_closed && st.reset_error.is_none() && !st.send_fin_requested {
                if st.send_buf.is_empty() {
                    self.ready.stage(self.stream_id);
                }
                st.send_fin_requested = true;
                st.flush_requested = true;
                should_notify = true;
            }
            // The peer has not finished sending: tell it to stop, otherwise it keeps pushing
            // data nobody reads until its stream window runs out and then stalls forever.
            let fin_reached = st.recv_fin_offset.is_some_and(|fin| max_seen >= fin);
            if !st.conn_closed && st.reset_error.is_none() && !st.recv_reset && !fin_reached {
                st.pending_stop_sending = Some(STREAM_ERR_CANCELLED);
                self.ready.control_dirty.store(true, Ordering::Release);
                should_notify = true;
            }
        }
        if should_notify {
            self.tx_notify.notify_one();
        }
    }
}

impl AsyncRead for AdtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock().unwrap();
        if !st.recv_buf.is_empty() {
            let to_read = st.recv_buf.read_into(buf);
            st.recv_consumed += to_read as u64;
            let prev_conn = self
                .conn_recv_consumed
                .fetch_add(to_read as u64, Ordering::Relaxed);
            let new_conn = prev_conn.saturating_add(to_read as u64);
            let mut should_notify =
                new_conn >= self.conn_recv_update_threshold.load(Ordering::Relaxed);

            // Offer more once a quarter of the window has been read. A reader that keeps up gets
            // twice as much each time.
            let remaining_win = st.recv_max_offset.saturating_sub(st.recv_consumed);
            if remaining_win <= (st.recv_window * 3) / 4 {
                st.want_more();
                self.ready.control_dirty.store(true, Ordering::Release);
                should_notify = true;
            }
            drop(st);
            if should_notify {
                self.tx_notify.notify_one();
            }
            return Poll::Ready(Ok(()));
        }

        if let Some(code) = st.reset_error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("stream {} reset with code {code}", st.stream_id),
            )));
        }
        if st.is_recv_eof() {
            return Poll::Ready(Ok(()));
        }
        if st.conn_closed {
            // The connection went away before the peer's FIN: report truncation instead of
            // a clean EOF so callers do not mistake a cut-off transfer for a complete one.
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!(
                    "adtp connection closed before stream {} finished: {}",
                    st.stream_id, st.close_reason
                ),
            )));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for AdtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut st = self.state.lock().unwrap();
        if st.conn_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("adtp connection closed: {}", st.close_reason),
            )));
        }
        if let Some(code) = st.reset_error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("stream {} reset with code {code}", st.stream_id),
            )));
        }
        if let Some(code) = st.send_stopped {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("stream {} stopped by peer with code {code}", st.stream_id),
            )));
        }
        if st.send_fin_requested {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write after shutdown",
            )));
        }

        // Per-stream backpressure: block only this stream if its send buffer is full.
        let avail = st.send_buf_limit.saturating_sub(st.send_buf.len());
        if avail == 0 {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(avail);
        if st.send_buf.is_empty() {
            self.ready.stage(self.stream_id);
        }
        st.send_buf.push_slice(&buf[..n]);
        drop(st);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock().unwrap();
        if st.conn_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("adtp connection closed: {}", st.close_reason),
            )));
        }
        st.flush_requested = true;
        drop(st);
        // Immediately wake the connection engine to flush trailing small packets.
        self.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock().unwrap();
        if !st.send_fin_requested {
            if st.send_buf.is_empty() {
                self.ready.stage(self.stream_id);
            }
            st.send_fin_requested = true;
            st.flush_requested = true;
        }
        drop(st);
        // Half-close: only signal FIN on this substream; read half remains completely open.
        self.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Connection-level stream multiplexer with DRR scheduling and two-level backpressure.
pub struct StreamMuxer {
    is_client: bool,
    next_local_stream_id: u64,
    local_stream_window: u64,
    peer_stream_window: u64,
    local_conn_window: u64,
    max_conn_window: u64,
    /// What a new stream is offered first. 0 lets its window grow step by step.
    opening_window: u64,
    conn_recv_max_offset: u64,
    /// Sum of every stream's receive high-water mark: what the peer has charged against
    /// `conn_recv_max_offset` so far.
    conn_recv_total: u64,
    /// Concurrent peer-initiated streams we advertised (`max_streams`).
    local_max_streams: u64,
    /// Concurrent locally initiated streams the peer advertised.
    peer_max_streams: u64,
    peer_stream_count: u64,
    local_stream_count: u64,
    stream_limit_violated: bool,
    conn_recv_consumed: Arc<AtomicU64>,
    conn_recv_update_threshold: Arc<AtomicU64>,
    conn_send_offset: u64,
    conn_send_max_offset: u64,
    streams: BTreeMap<u64, Arc<Mutex<StreamState>>>,
    closed_peer_streams: HashSet<u64>,
    closed_peer_watermark: u64,
    ready: Arc<ReadyStreams>,
    drr_queue: VecDeque<u64>,
    tx_notify: Arc<Notify>,
    accept_tx: mpsc::UnboundedSender<AdtpStream>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MuxTraceSnapshot {
    pub(crate) fc_headroom: u64,
    pub(crate) stream_queued_bytes: usize,
    pub(crate) conn_fc_blocked: bool,
    pub(crate) stream_fc_blocked: bool,
    pub(crate) rx_hol_blocked: bool,
}

const MIN_STREAM_WINDOW: u64 = 16 * 1024;
/// What a stream is offered first, if the connection may grow to `ROOMY_CONNECTION`.
const OPENING_WINDOW: u64 = 16 * 1024 * 1024;
const ROOMY_CONNECTION: u64 = 64 * 1024 * 1024;
/// A stream that has not asked for more window for this long is idle, or its reader has stopped.
const QUIET_STREAM: Duration = Duration::from_secs(2);

/// How far the receive window of a connection may grow from `conn_window`.
pub(crate) fn max_conn_window(conn_window: u64) -> u64 {
    if conn_window >= 4 * 1024 * 1024 {
        conn_window.saturating_mul(16).min(64 * 1024 * 1024)
    } else {
        conn_window.saturating_mul(4).min(16 * 1024 * 1024)
    }
    .max(conn_window)
}

impl StreamMuxer {
    pub fn new(
        is_client: bool,
        local_conn_window: u64,
        peer_conn_window: u64,
        local_stream_window: u64,
        peer_stream_window: u64,
        tx_notify: Arc<Notify>,
        accept_tx: mpsc::UnboundedSender<AdtpStream>,
    ) -> Self {
        let conn_win = local_conn_window.max(64 * 1024);
        let max_conn_win = max_conn_window(conn_win);
        let init_threshold = conn_win / 4;
        Self {
            is_client,
            // Client-initiated streams are even (2, 4, ...); server-initiated are odd (1, 3, ...).
            next_local_stream_id: if is_client { 2 } else { 1 },
            local_stream_window: local_stream_window.max(16 * 1024),
            peer_stream_window: peer_stream_window.max(16 * 1024),
            local_conn_window: conn_win,
            max_conn_window: max_conn_win,
            opening_window: if max_conn_win >= ROOMY_CONNECTION {
                OPENING_WINDOW
            } else {
                0
            },
            conn_recv_max_offset: conn_win,
            conn_recv_total: 0,
            local_max_streams: u64::MAX,
            peer_max_streams: u64::MAX,
            peer_stream_count: 0,
            local_stream_count: 0,
            stream_limit_violated: false,
            conn_recv_consumed: Arc::new(AtomicU64::new(0)),
            conn_recv_update_threshold: Arc::new(AtomicU64::new(init_threshold)),
            conn_send_offset: 0,
            conn_send_max_offset: peer_conn_window.max(64 * 1024),
            streams: BTreeMap::new(),
            closed_peer_streams: HashSet::new(),
            closed_peer_watermark: 0,
            ready: Arc::default(),
            drr_queue: VecDeque::new(),
            tx_notify,
            accept_tx,
        }
    }

    /// Install the negotiated concurrent-stream limits: `local_max` is what this endpoint
    /// advertised (bounds peer-initiated streams), `peer_max` is what the peer advertised
    /// (bounds locally initiated streams).
    pub fn set_stream_limits(&mut self, local_max: u64, peer_max: u64) {
        self.local_max_streams = local_max.max(1);
        self.peer_max_streams = peer_max.max(1);
    }

    /// Let windows grow step by step. With several sockets the peer has to learn the rate of
    /// every route, and much room from the start makes it overfill their queues.
    pub(crate) fn grow_windows_slowly(&mut self) {
        self.opening_window = 0;
    }

    /// Snapshot of flow-control headroom and queued send bytes for diagnostic tracing.
    pub(crate) fn trace_snapshot(&self) -> MuxTraceSnapshot {
        let conn_avail = self
            .conn_send_max_offset
            .saturating_sub(self.conn_send_offset);
        let mut stream_queued_bytes = 0usize;
        let mut backlogged_avail = 0u64;
        let mut has_backlogged = false;
        let mut open_avail = 0u64;
        let mut has_open_send = false;
        let mut rx_hol_blocked = false;
        for s in self.streams.values() {
            let st = s.lock().unwrap();
            if st.conn_closed || st.reset_error.is_some() {
                continue;
            }
            let buf_len = st.send_buf.len();
            stream_queued_bytes = stream_queued_bytes.saturating_add(buf_len);
            let stream_win = st.send_peer_max_offset.saturating_sub(st.send_next_offset);
            if buf_len > 0 {
                has_backlogged = true;
                backlogged_avail = backlogged_avail.saturating_add(stream_win);
            } else if !st.send_fin_sent {
                has_open_send = true;
                open_avail = open_avail.max(stream_win);
            }
            if !st.reorder.is_empty() && st.recv_max_offset <= st.recv_highwater {
                rx_hol_blocked = true;
            }
        }
        let fc_headroom = if has_backlogged {
            conn_avail.min(backlogged_avail)
        } else if has_open_send {
            conn_avail.min(open_avail)
        } else {
            conn_avail
        };
        MuxTraceSnapshot {
            fc_headroom,
            stream_queued_bytes,
            conn_fc_blocked: stream_queued_bytes > 0 && conn_avail == 0,
            stream_fc_blocked: stream_queued_bytes > 0 && conn_avail > 0 && backlogged_avail == 0,
            rx_hol_blocked,
        }
    }

    /// True when opening another local stream would exceed the peer's `max_streams`.
    pub fn local_stream_limit_reached(&self) -> bool {
        self.local_stream_count >= self.peer_max_streams
    }

    /// True once the peer opened far more streams than `max_streams` allows; the connection
    /// should be closed with [`CONN_ERR_STREAM_LIMIT`].
    pub fn stream_limit_violated(&self) -> bool {
        self.stream_limit_violated
    }

    fn insert_stream(&mut self, stream_id: u64, state: Arc<Mutex<StreamState>>) {
        if self.streams.insert(stream_id, state).is_none() {
            if self.is_peer_initiated(stream_id) {
                self.peer_stream_count += 1;
            } else {
                self.local_stream_count += 1;
            }
        }
    }

    /// Look up a stream, creating it when `stream_id` is a new peer-initiated stream.
    /// Streams beyond `max_streams` are refused: they get no handle, discard everything the
    /// peer sends (keeping flow-control accounting exact) and answer with
    /// `STOP_SENDING` + `STREAM_RESET`. A peer that keeps opening streams regardless trips
    /// `stream_limit_violated`.
    fn get_or_create_stream(&mut self, stream_id: u64) -> Option<Arc<Mutex<StreamState>>> {
        if stream_id == 0 {
            return None;
        }
        if let Some(s) = self.streams.get(&stream_id) {
            return Some(s.clone());
        }
        if !self.is_peer_initiated(stream_id) || self.is_peer_stream_closed(stream_id) {
            return None;
        }
        let hard_cap = self.local_max_streams.saturating_mul(2).saturating_add(16);
        if self.peer_stream_count >= hard_cap {
            self.stream_limit_violated = true;
            return None;
        }
        let refused = self.peer_stream_count >= self.local_max_streams;
        let s = Arc::new(Mutex::new(self.new_stream(stream_id)));
        self.insert_stream(stream_id, s.clone());
        if refused {
            let mut st = s.lock().unwrap();
            st.handle_dropped = true;
            st.send_fin_requested = true;
            st.send_fin_sent = true;
            st.pending_stop_sending = Some(STREAM_ERR_REFUSED);
            st.pending_reset = Some((STREAM_ERR_REFUSED, 0));
            self.ready.control_dirty.store(true, Ordering::Release);
            drop(st);
            self.tx_notify.notify_one();
        } else {
            let handle = AdtpStream::new(
                stream_id,
                self.ready.clone(),
                s.clone(),
                self.tx_notify.clone(),
                self.conn_recv_consumed.clone(),
                self.conn_recv_update_threshold.clone(),
            );
            let _ = self.accept_tx.send(handle);
        }
        Some(s)
    }

    fn credit_conn_window(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let prev = self.conn_recv_consumed.fetch_add(bytes, Ordering::Relaxed);
        if prev.saturating_add(bytes) >= self.conn_recv_update_threshold.load(Ordering::Relaxed) {
            self.tx_notify.notify_one();
        }
    }

    fn is_peer_initiated(&self, stream_id: u64) -> bool {
        if self.is_client {
            !stream_id.is_multiple_of(2)
        } else {
            stream_id.is_multiple_of(2)
        }
    }

    fn is_peer_stream_closed(&self, stream_id: u64) -> bool {
        stream_id <= self.closed_peer_watermark || self.closed_peer_streams.contains(&stream_id)
    }

    fn record_closed_peer_stream(&mut self, stream_id: u64) {
        if stream_id <= self.closed_peer_watermark {
            return;
        }
        self.closed_peer_streams.insert(stream_id);
        loop {
            let next = if self.closed_peer_watermark == 0 {
                if self.is_client { 1 } else { 2 }
            } else {
                self.closed_peer_watermark + 2
            };
            if self.closed_peer_streams.remove(&next) {
                self.closed_peer_watermark = next;
            } else {
                break;
            }
        }
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Reclaim fully closed streams from `self.streams` and `self.drr_queue` so long-lived
    /// multiplexed connections do not leak memory. Closed peer stream IDs are tracked via a
    /// compact watermark + set so late retransmitted `STREAM` frames cannot re-spawn them.
    pub fn gc_closed_streams(&mut self) -> usize {
        let mut to_remove = Vec::new();
        for (&id, st_arc) in &self.streams {
            let st = st_arc.lock().unwrap();
            if st.is_fully_closed() && (st.conn_closed || !st.has_pending_control()) {
                to_remove.push(id);
            }
        }
        if to_remove.is_empty() {
            return 0;
        }
        let removed_set: HashSet<u64> = to_remove.iter().copied().collect();
        for id in &to_remove {
            self.streams.remove(id);
            if self.is_peer_initiated(*id) {
                self.peer_stream_count = self.peer_stream_count.saturating_sub(1);
                self.record_closed_peer_stream(*id);
            } else {
                self.local_stream_count = self.local_stream_count.saturating_sub(1);
            }
        }
        self.ready.drain_into(&mut self.drr_queue);
        self.drr_queue.retain(|id| !removed_set.contains(id));
        to_remove.len()
    }

    pub fn update_peer_windows(&mut self, conn_window: u64, stream_window: u64) {
        self.conn_send_max_offset = self.conn_send_max_offset.max(conn_window);
        self.peer_stream_window = stream_window.max(16 * 1024);
        for st_arc in self.streams.values() {
            let mut st = st_arc.lock().unwrap();
            if st.send_peer_max_offset < self.peer_stream_window {
                st.send_peer_max_offset = self.peer_stream_window;
                let limit = (stream_window as usize).clamp(32 * 1024, 32 * 1024 * 1024);
                st.send_buf_limit = st.send_buf_limit.max(limit);
                if let Some(w) = st.write_waker.take() {
                    w.wake();
                }
            }
        }
    }

    /// Open a new locally initiated bidirectional stream.
    pub fn open_stream(&mut self) -> AdtpStream {
        let id = self.next_local_stream_id;
        self.next_local_stream_id += 2;
        let mut st = self.new_stream(id);
        // The offer goes out with the first data, so that the answer finds room from the start.
        if st.opening_window > 0 {
            st.wanted_window = Some(st.opening_window);
            self.local_conn_window = self.local_conn_window.max(2 * OPENING_WINDOW);
            self.ready.control_dirty.store(true, Ordering::Release);
        }
        let state = Arc::new(Mutex::new(st));
        self.insert_stream(id, state.clone());
        AdtpStream::new(
            id,
            self.ready.clone(),
            state,
            self.tx_notify.clone(),
            self.conn_recv_consumed.clone(),
            self.conn_recv_update_threshold.clone(),
        )
    }

    /// Handle an incoming `STREAM` frame, auto-creating peer-initiated streams.
    pub fn on_stream_frame(&mut self, stream_id: u64, offset: u64, fin: bool, data: Bytes) {
        self.accept_stream_bytes(stream_id, offset, fin, data);
    }

    pub(crate) fn accept_stream_bytes(
        &mut self,
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: Bytes,
    ) -> usize {
        let Some(state) = self.get_or_create_stream(stream_id) else {
            return 0;
        };
        // Connection-level receive window: the peer may not push the sum of all stream
        // high-water marks past what `WINDOW_UPDATE(stream 0)` advertised.
        let conn_budget = self
            .conn_recv_max_offset
            .saturating_sub(self.conn_recv_total);
        let mut st = state.lock().unwrap();
        let (added, discarded, growth) =
            st.on_incoming_data_limited(offset, fin, data, conn_budget);
        let has_stream_wu = st.wanted_window.is_some();
        drop(st);
        self.conn_recv_total += growth;
        self.credit_conn_window(discarded);
        let conn_reorder_low = self.max_conn_window >= 16 * 1024 * 1024
            && self
                .conn_recv_max_offset
                .saturating_sub(self.conn_recv_total)
                <= self.local_conn_window / 2;
        if has_stream_wu || conn_reorder_low {
            if has_stream_wu {
                self.ready.control_dirty.store(true, Ordering::Release);
            }
            self.tx_notify.notify_one();
        }
        added
    }

    /// Handle an incoming `STREAM_RESET`: the peer's send direction ends at `final_size`.
    pub fn on_stream_reset(&mut self, stream_id: u64, error_code: u64, final_size: u64) {
        let Some(state) = self.get_or_create_stream(stream_id) else {
            return;
        };
        let conn_budget = self
            .conn_recv_max_offset
            .saturating_sub(self.conn_recv_total);
        let mut st = state.lock().unwrap();
        let (growth, credit) = st.on_peer_reset(error_code, final_size, conn_budget);
        drop(st);
        self.conn_recv_total += growth;
        self.credit_conn_window(credit);
    }

    /// Handle an incoming `STOP_SENDING`: the peer no longer reads this stream.
    pub fn on_stop_sending(&mut self, stream_id: u64, error_code: u64) {
        let Some(state) = self.get_or_create_stream(stream_id) else {
            return;
        };
        let queued = state.lock().unwrap().on_peer_stop_sending(error_code);
        if queued {
            self.ready.control_dirty.store(true, Ordering::Release);
            self.tx_notify.notify_one();
        }
    }

    /// Handle an incoming `WINDOW_UPDATE` (`stream_id == 0` for connection, `> 0` for stream).
    pub fn on_window_update(&mut self, stream_id: u64, max_offset: u64) {
        if stream_id == 0 {
            if max_offset > self.conn_send_max_offset {
                self.conn_send_max_offset = max_offset;
                for s in self.streams.values() {
                    let mut st = s.lock().unwrap();
                    if let Some(w) = st.write_waker.take() {
                        w.wake();
                    }
                }
            }
        } else if let Some(s) = self.get_or_create_stream(stream_id) {
            // The offer may be here before the first data.
            let mut st = s.lock().unwrap();
            if max_offset > st.send_peer_max_offset {
                st.send_peer_max_offset = max_offset;
                let advertised = max_offset.saturating_sub(st.send_next_offset) as usize;
                st.send_buf_limit = st
                    .send_buf_limit
                    .max(advertised.clamp(32 * 1024, 32 * 1024 * 1024));
                if let Some(w) = st.write_waker.take() {
                    w.wake();
                }
            }
        }
    }

    /// Collect any pending `WINDOW_UPDATE` frames (both connection-level and per-stream),
    /// plus the `STOP_SENDING` / `STREAM_RESET` frames streams owe the peer.
    pub fn take_window_updates(&mut self) -> Vec<Frame> {
        let mut updates = Vec::new();
        let consumed = self.conn_recv_consumed.load(Ordering::Relaxed);
        let reorder_conn_low = self.max_conn_window >= 16 * 1024 * 1024
            && self
                .conn_recv_max_offset
                .saturating_sub(self.conn_recv_total)
                <= self.local_conn_window / 2
            && self.conn_recv_total.saturating_sub(consumed) < self.max_conn_window;
        if self.conn_recv_max_offset.saturating_sub(consumed) <= (self.local_conn_window * 3) / 4
            || reorder_conn_low
        {
            if self.local_conn_window < self.max_conn_window
                && (consumed >= self.local_conn_window / 2 || reorder_conn_low)
            {
                self.local_conn_window = (self.local_conn_window * 2).min(self.max_conn_window);
            }
            let new_max = consumed + self.local_conn_window;
            if new_max > self.conn_recv_max_offset {
                self.conn_recv_max_offset = new_max;
                let next_threshold = new_max.saturating_sub((self.local_conn_window * 3) / 4);
                self.conn_recv_update_threshold
                    .store(next_threshold, Ordering::Relaxed);
                updates.push(Frame::WindowUpdate {
                    stream_id: 0,
                    max_offset: new_max,
                });
            }
        }
        // Clear before scanning so concurrent producers can request another pass.
        if !self.ready.control_dirty.load(Ordering::Acquire) {
            return updates;
        }
        self.ready.control_dirty.swap(false, Ordering::AcqRel);
        let now = Instant::now();
        let mut held = 0;
        let mut wanting = Vec::new();
        for s in self.streams.values() {
            let mut st = s.lock().unwrap();
            held += st.held(now);
            if st.wanted_window.is_some() {
                wanting.push(s);
            }
            if let Some(error_code) = st.pending_stop_sending.take() {
                updates.push(Frame::StopSending {
                    stream_id: st.stream_id,
                    error_code,
                });
            }
            if let Some((error_code, final_size)) = st.pending_reset.take() {
                updates.push(Frame::StreamReset {
                    stream_id: st.stream_id,
                    error_code,
                    final_size,
                });
            }
        }
        let mut largest = 0;
        for s in wanting {
            let mut st = s.lock().unwrap();
            // What a stream holds may have changed since, as its reader does not wait.
            let others = held.saturating_sub(st.held(now));
            let most = self.most_for_stream(others, st.recv_consumed > 0);
            if let Some(max_offset) = st.offer_window(most, now) {
                updates.push(Frame::WindowUpdate {
                    stream_id: st.stream_id,
                    max_offset,
                });
            }
            held = others + st.held(now);
            largest = largest.max(st.recv_window);
        }
        // The connection has to hold more than one stream may take.
        let roomier = (2 * largest).min(self.max_conn_window);
        if self.opening_window > 0 && roomier > self.local_conn_window {
            self.local_conn_window = roomier;
            self.tx_notify.notify_one();
        }
        updates
    }

    /// The largest window for a stream while others hold `others` bytes. What is unread counts
    /// against the window of the connection, and streams that nobody reads must not use it up.
    /// So each takes a part of what the ones before left, and less if it has not been read yet.
    fn most_for_stream(&self, others: u64, read: bool) -> u64 {
        let all = self.max_conn_window;
        let free = (all / 4 * 3).saturating_sub(others);
        if read {
            let part = (free / 3 * 2).max(all.saturating_sub(others) / 4);
            // Never nothing, from which it could not grow again.
            part.max(MIN_STREAM_WINDOW)
        } else {
            // The peer may send as much as a stream starts with in any case.
            (free / 3).max(self.local_stream_window)
        }
    }

    fn new_stream(&self, id: u64) -> StreamState {
        let mut st = StreamState::new(id, self.local_stream_window, self.peer_stream_window);
        st.opening_window = self.opening_window;
        st
    }

    /// Deficit Round-Robin (DRR) scheduler: pop the next `STREAM` frame up to `max_data_len`.
    /// Streams blocked on their own per-stream window are skipped without stalling other streams.
    ///
    /// `min_backlog` leaves streams alone that have fewer bytes waiting, all ready streams taken
    /// to be alike (0 takes any): a slower path must not delay what a faster one sends soon.
    pub fn pop_next_stream_frame(
        &mut self,
        max_data_len: usize,
        min_backlog: usize,
    ) -> Option<Frame> {
        self.ready.drain_into(&mut self.drr_queue);
        if max_data_len == 0 || self.drr_queue.is_empty() {
            return None;
        }
        let conn_avail = self
            .conn_send_max_offset
            .saturating_sub(self.conn_send_offset) as usize;
        let count = self.drr_queue.len();

        for _ in 0..count {
            let id = self.drr_queue.pop_front()?;
            let Some(st_arc) = self.streams.get(&id) else {
                continue;
            };
            let mut st = st_arc.lock().unwrap();
            if st.reset_error.is_some() || st.conn_closed {
                continue;
            }
            if st.send_buf.len().saturating_mul(count) < min_backlog {
                drop(st);
                self.drr_queue.push_back(id);
                continue;
            }

            let stream_avail = st.sendable_bytes();
            let can_send = stream_avail.min(conn_avail).min(max_data_len);

            if can_send > 0 {
                let offset = st.send_next_offset;
                let payload = st.send_buf.pop_bytes(can_send);
                st.send_next_offset += can_send as u64;
                self.conn_send_offset += can_send as u64;
                st.flush_requested = false;

                let fin = st.send_fin_requested && st.send_buf.is_empty() && !st.send_fin_sent;
                if fin {
                    st.send_fin_sent = true;
                }
                if let Some(w) = st.write_waker.take() {
                    w.wake();
                }
                let keep = !st.send_buf.is_empty();
                drop(st);
                if keep {
                    self.drr_queue.push_back(id);
                }
                return Some(Frame::Stream {
                    stream_id: id,
                    offset,
                    fin,
                    data: payload,
                });
            } else if st.has_pending_fin() {
                let offset = st.send_next_offset;
                st.send_fin_sent = true;
                st.flush_requested = false;
                return Some(Frame::Stream {
                    stream_id: id,
                    offset,
                    fin: true,
                    data: Bytes::new(),
                });
            } else {
                let keep = !st.send_buf.is_empty();
                drop(st);
                if keep {
                    self.drr_queue.push_back(id);
                }
            }
        }
        None
    }

    /// Like [`Self::pop_next_stream_frame`], for streams that may send before the handshake.
    pub(crate) fn pop_early_frame(&mut self, max_data_len: usize) -> Option<Frame> {
        self.ready.drain_into(&mut self.drr_queue);
        let next = self.drr_queue.iter().position(|id| {
            self.streams.get(id).is_some_and(|s| {
                let st = s.lock().unwrap();
                st.early && (st.sendable_bytes() > 0 || st.has_pending_fin())
            })
        })?;
        let id = self.drr_queue.remove(next)?;
        self.drr_queue.push_front(id);
        self.pop_next_stream_frame(max_data_len, 0)
    }

    /// True if any active or staged stream has sendable bytes or a pending FIN, and at least
    /// `min_backlog` bytes waiting as in [`Self::pop_next_stream_frame`].
    pub fn has_sendable_data(&self, min_backlog: usize) -> bool {
        let conn_avail = self
            .conn_send_max_offset
            .saturating_sub(self.conn_send_offset);
        let count = self.drr_queue.len().max(1);
        let sendable = |id: &u64| {
            self.streams.get(id).is_some_and(|s| {
                let st = s.lock().unwrap();
                !st.conn_closed
                    && st.reset_error.is_none()
                    && st.send_buf.len().saturating_mul(count) >= min_backlog
                    && ((conn_avail > 0 && st.sendable_bytes() > 0) || st.has_pending_fin())
            })
        };
        if self.drr_queue.iter().any(sendable) {
            return true;
        }
        if !self.ready.has_staged.load(Ordering::Acquire) {
            return false;
        }
        let staged = self.ready.staged.lock().unwrap().clone();
        staged.iter().any(sendable)
    }

    /// True if any open stream has queued bytes blocked by connection or stream flow control.
    pub fn is_flow_control_blocked(&self) -> bool {
        let conn_avail = self
            .conn_send_max_offset
            .saturating_sub(self.conn_send_offset);
        let blocked = |id: &u64| {
            self.streams.get(id).is_some_and(|s| {
                let st = s.lock().unwrap();
                !st.conn_closed
                    && st.reset_error.is_none()
                    && !st.send_buf.is_empty()
                    && (conn_avail == 0 || st.sendable_bytes() == 0)
            })
        };
        if self.drr_queue.iter().any(blocked) {
            return true;
        }
        if !self.ready.has_staged.load(Ordering::Acquire) {
            return false;
        }
        let staged = self.ready.staged.lock().unwrap().clone();
        staged.iter().any(blocked)
    }

    /// Mark all streams as closed and wake all pending readers/writers.
    pub fn close_all(&mut self, reason: &'static str) {
        for s in self.streams.values() {
            let mut st = s.lock().unwrap();
            st.conn_closed = true;
            st.close_reason = reason;
            if let Some(w) = st.read_waker.take() {
                w.wake();
            }
            if let Some(w) = st.write_waker.take() {
                w.wake();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn out_of_order_fin_does_not_truncate_tail_and_ignores_spurious_fin() {
        let mut st = StreamState::new(2, 64 * 1024, 64 * 1024);
        // Tail FIN arrives early at offset 10 with 5 bytes -> fin_offset = 15
        st.on_incoming_data(10, true, Bytes::from_static(b"world"));
        assert!(!st.is_recv_eof());
        assert_eq!(st.recv_fin_offset, Some(15));

        // Spurious/duplicate smaller FIN at offset 5 must NOT overwrite fin_offset
        st.on_incoming_data(5, true, Bytes::new());
        assert_eq!(st.recv_fin_offset, Some(15));

        // Out-of-order prefix [0..10] arrives -> contiguous 15 bytes assembled
        let (added, _) = st.on_incoming_data(0, false, Bytes::from_static(b"0123456789"));
        assert_eq!(added, 15);
        assert_eq!(st.recv_next_offset, 15);
        assert!(!st.is_recv_eof()); // recv_buf still has 15 unread bytes
        let got = st.recv_buf.drain_to_vec();
        assert_eq!(got, b"0123456789world");
        assert!(st.is_recv_eof());
    }

    #[test]
    fn dropped_unread_stream_releases_conn_flow_control_and_gcs() {
        let tx_notify = Arc::new(Notify::new());
        let (accept_tx, mut accept_rx) = mpsc::unbounded_channel();
        let mut mux = StreamMuxer::new(
            false,
            64 * 1024,
            64 * 1024,
            32 * 1024,
            32 * 1024,
            tx_notify,
            accept_tx,
        );
        // In-order [0..4000] + out-of-order [8000..12000] arrive before handle drops
        mux.on_stream_frame(2, 0, false, Bytes::from(vec![0xAA; 4000]));
        mux.on_stream_frame(2, 8000, false, Bytes::from(vec![0xBB; 4000]));
        let s2 = accept_rx.try_recv().unwrap();
        drop(s2);
        // High-water mark is 12000; dropping must credit 12000 to conn_recv_consumed
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 12_000);
        // Gap [4000..8000] arriving after drop must NOT double-count beyond high-water 12000
        mux.on_stream_frame(2, 4000, false, Bytes::from(vec![0xCC; 4000]));
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 12_000);
        // New tail [12000..20000] with FIN advances high-water by 8000 -> total 20000 ( triggers conn WINDOW_UPDATE)
        mux.on_stream_frame(2, 12_000, true, Bytes::from(vec![0xDD; 8000]));
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 20_000);
        let updates = mux.take_window_updates();
        assert!(
            updates
                .iter()
                .any(|f| matches!(f, Frame::WindowUpdate { stream_id: 0, .. }))
        );
        // Pop automatic FIN emitted by dropped stream, then GC reclaims it completely
        let fin_frame = mux.pop_next_stream_frame(1200, 0);
        assert!(matches!(
            fin_frame,
            Some(Frame::Stream {
                stream_id: 2,
                fin: true,
                ..
            })
        ));
        assert_eq!(mux.gc_closed_streams(), 1);
        assert_eq!(mux.active_stream_count(), 0);
    }

    fn test_mux(
        conn_win: u64,
        stream_win: u64,
    ) -> (StreamMuxer, mpsc::UnboundedReceiver<AdtpStream>) {
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let mux = StreamMuxer::new(
            false,
            conn_win,
            conn_win,
            stream_win,
            stream_win,
            Arc::new(Notify::new()),
            accept_tx,
        );
        (mux, accept_rx)
    }

    #[test]
    fn dropped_handle_sends_stop_sending_and_keeps_crediting_late_data() {
        let (mut mux, mut accept_rx) = test_mux(64 * 1024, 32 * 1024);
        mux.on_stream_frame(2, 0, false, Bytes::from(vec![0xAA; 1000]));
        drop(accept_rx.try_recv().unwrap());
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 1000);

        // The peer is told to stop instead of filling a window nobody will ever reopen.
        let updates = mux.take_window_updates();
        assert!(updates.iter().any(|f| matches!(
            f,
            Frame::StopSending {
                stream_id: 2,
                error_code: STREAM_ERR_CANCELLED
            }
        )));

        // The automatic FIN goes out; the peer has not finished, so the state must stay:
        // it is the only record of what the peer charged to the connection window.
        assert!(matches!(
            mux.pop_next_stream_frame(1200, 0),
            Some(Frame::Stream {
                stream_id: 2,
                fin: true,
                ..
            })
        ));
        assert_eq!(mux.gc_closed_streams(), 0);

        // Data that was already in flight is still credited back to the connection window.
        mux.on_stream_frame(2, 1000, false, Bytes::from(vec![0xBB; 9000]));
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 10_000);

        // The peer answers STOP_SENDING with a reset whose final size covers bytes we never
        // saw (lost in transit): those are credited too, then the stream is reclaimed.
        mux.on_stream_reset(2, STREAM_ERR_CANCELLED, 14_000);
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 14_000);
        assert_eq!(mux.gc_closed_streams(), 1);
        assert_eq!(mux.active_stream_count(), 0);
    }

    #[tokio::test]
    async fn scheduler_parks_idle_streams_and_reactivates_data_and_fin_once() {
        let (mut mux, _rx) = test_mux(64 * 1024, 32 * 1024);
        let _idle: Vec<_> = (0..128).map(|_| mux.open_stream()).collect();
        let mut a = mux.open_stream();
        let mut b = mux.open_stream();
        assert!(mux.drr_queue.is_empty());
        a.write_all(b"a").await.unwrap();
        a.write_all(b"b").await.unwrap();
        b.write_all(b"x").await.unwrap();
        assert!(mux.has_sendable_data(0));
        for id in [a.stream_id(), b.stream_id(), a.stream_id()] {
            assert!(matches!(mux.pop_next_stream_frame(1, 0),
                Some(Frame::Stream { stream_id, .. }) if stream_id == id));
        }
        assert!(mux.drr_queue.is_empty());
        assert!(!mux.has_sendable_data(0));
        a.write_all(b"c").await.unwrap();
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        assert!(matches!(
            mux.pop_next_stream_frame(1, 0),
            Some(Frame::Stream {
                offset: 2,
                fin: true,
                ..
            })
        ));
        assert!(matches!(
            mux.pop_next_stream_frame(1, 0),
            Some(Frame::Stream {
                offset: 1,
                fin: true,
                ..
            })
        ));
        assert!(mux.drr_queue.is_empty());
        assert!(!mux.has_sendable_data(0));
    }

    #[tokio::test]
    async fn stop_sending_aborts_send_side_with_reset_carrying_final_size() {
        let (mut mux, _accept_rx) = test_mux(64 * 1024, 32 * 1024);
        let mut s = mux.open_stream();
        let id = s.stream_id();
        s.write_all(&[1u8; 3000]).await.unwrap();
        assert!(matches!(
            mux.pop_next_stream_frame(1000, 0),
            Some(Frame::Stream { fin: false, .. })
        ));
        let sent = s.state.lock().unwrap().send_next_offset;

        mux.on_stop_sending(id, 7);
        let updates = mux.take_window_updates();
        assert!(updates.iter().any(|f| matches!(
            f,
            Frame::StreamReset { stream_id, error_code: 7, final_size }
                if *stream_id == id && *final_size == sent
        )));
        // Nothing more is emitted for the stream, and writers see the abort.
        assert!(mux.pop_next_stream_frame(1000, 0).is_none());
        assert_eq!(s.state.lock().unwrap().send_stopped, Some(7));
    }

    #[test]
    fn connection_receive_window_is_enforced_across_streams() {
        // 64 KiB connection window, 48 KiB per stream: two streams may not buffer 96 KiB.
        let (mut mux, mut accept_rx) = test_mux(64 * 1024, 48 * 1024);
        mux.on_stream_frame(2, 0, false, Bytes::from(vec![1u8; 48 * 1024]));
        mux.on_stream_frame(4, 0, false, Bytes::from(vec![2u8; 48 * 1024]));
        let s2 = accept_rx.try_recv().unwrap();
        let s4 = accept_rx.try_recv().unwrap();
        assert_eq!(s2.state.lock().unwrap().recv_buf.len(), 48 * 1024);
        assert_eq!(s4.state.lock().unwrap().recv_buf.len(), 16 * 1024);
        assert_eq!(mux.conn_recv_total, 64 * 1024);

        // Out-of-order data beyond the connection window is not parked in `reorder` either.
        mux.on_stream_frame(6, 8 * 1024, false, Bytes::from(vec![3u8; 1024]));
        let s6 = accept_rx.try_recv().unwrap();
        assert!(s6.state.lock().unwrap().reorder.is_empty());
        assert_eq!(mux.conn_recv_total, 64 * 1024);
    }

    #[test]
    fn peer_streams_beyond_max_streams_are_refused_and_flood_is_flagged() {
        let (mut mux, mut accept_rx) = test_mux(1024 * 1024, 16 * 1024);
        mux.set_stream_limits(2, 3);
        for id in [2u64, 4, 6] {
            mux.on_stream_frame(id, 0, false, Bytes::from(vec![9u8; 100]));
        }
        let _s2 = accept_rx.try_recv().unwrap();
        let _s4 = accept_rx.try_recv().unwrap();
        assert!(
            accept_rx.try_recv().is_err(),
            "third stream must not reach the application"
        );
        let updates = mux.take_window_updates();
        assert!(updates.iter().any(|f| matches!(
            f,
            Frame::StopSending {
                stream_id: 6,
                error_code: STREAM_ERR_REFUSED
            }
        )));
        assert!(updates.iter().any(|f| matches!(
            f,
            Frame::StreamReset {
                stream_id: 6,
                error_code: STREAM_ERR_REFUSED,
                ..
            }
        )));
        // The refused stream's bytes are credited, not leaked.
        assert_eq!(mux.conn_recv_consumed.load(Ordering::Relaxed), 100);
        assert!(!mux.stream_limit_violated());

        // A peer that ignores the limit cannot grow state without bound.
        for id in (8u64..400).step_by(2) {
            mux.on_stream_frame(id, 0, false, Bytes::from_static(b"x"));
        }
        assert!(mux.stream_limit_violated());
        assert!(mux.active_stream_count() <= 2 * 2 + 16);

        // Local opens respect the peer's limit.
        assert!(!mux.local_stream_limit_reached());
        let _a = mux.open_stream();
        let _b = mux.open_stream();
        let _c = mux.open_stream();
        assert!(mux.local_stream_limit_reached());
    }

    #[tokio::test]
    async fn connection_close_before_fin_is_an_error_not_eof() {
        let (mut mux, mut accept_rx) = test_mux(64 * 1024, 32 * 1024);
        mux.on_stream_frame(2, 0, false, Bytes::from_static(b"partial"));
        mux.on_stream_frame(4, 0, true, Bytes::from_static(b"complete"));
        let mut cut = accept_rx.try_recv().unwrap();
        let mut done = accept_rx.try_recv().unwrap();
        mux.close_all("test");

        let mut buf = Vec::new();
        let err = cut.read_to_end(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(buf, b"partial");

        // A stream whose FIN did arrive still ends cleanly.
        let mut buf = Vec::new();
        done.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"complete");
    }

    #[test]
    fn reorder_buffer_enforces_recv_window_bound() {
        let mut st = StreamState::new(2, 16 * 1024, 16 * 1024);
        // Out-of-window segment must be dropped rather than growing reorder map
        st.on_incoming_data(32 * 1024, false, Bytes::from(vec![0xAA; 1024]));
        assert!(st.reorder.is_empty());
        // Partially overlapping segment is clamped to recv_max_offset
        st.on_incoming_data(16 * 1024 - 10, false, Bytes::from(vec![0xBB; 100]));
        assert_eq!(st.reorder.get(&(16 * 1024 - 10)).map(|b| b.len()), Some(10));
    }

    #[tokio::test]
    async fn conn_window_update_wakes_engine_across_multiple_streams() {
        let tx_notify = Arc::new(Notify::new());
        let (accept_tx, mut accept_rx) = mpsc::unbounded_channel();
        // Small 64 KiB conn window, 64 KiB per-stream window.
        // Reading 10 KiB each from 2 streams = 20 KiB >= 16 KiB (25% conn window)
        // must wake tx_notify even though neither stream hit its own 16 KiB threshold.
        let mut mux = StreamMuxer::new(
            false,
            64 * 1024,
            64 * 1024,
            64 * 1024,
            64 * 1024,
            tx_notify.clone(),
            accept_tx,
        );
        mux.on_stream_frame(2, 0, false, Bytes::from(vec![1u8; 10 * 1024]));
        mux.on_stream_frame(4, 0, false, Bytes::from(vec![2u8; 10 * 1024]));
        let mut s2 = accept_rx.recv().await.unwrap();
        let mut s4 = accept_rx.recv().await.unwrap();

        let notified = tx_notify.notified();
        tokio::pin!(notified);

        let mut buf = vec![0u8; 10 * 1024];
        s2.read_exact(&mut buf).await.unwrap();
        s4.read_exact(&mut buf).await.unwrap();

        // Must be immediately notified without hanging
        tokio::time::timeout(std::time::Duration::from_millis(50), notified)
            .await
            .expect("conn-level WINDOW_UPDATE must wake tx_notify");

        let updates = mux.take_window_updates();
        assert!(
            updates
                .iter()
                .any(|f| matches!(f, Frame::WindowUpdate { stream_id: 0, .. }))
        );
    }

    #[test]
    fn gc_closed_streams_reclaims_memory_and_blocks_recreation() {
        let tx_notify = Arc::new(Notify::new());
        let (accept_tx, mut accept_rx) = mpsc::unbounded_channel();
        let mut mux = StreamMuxer::new(
            false,
            64 * 1024,
            64 * 1024,
            16 * 1024,
            16 * 1024,
            tx_notify,
            accept_tx,
        );

        // Peer opens stream 2 with empty FIN
        mux.on_stream_frame(2, 0, true, Bytes::new());
        assert_eq!(mux.active_stream_count(), 1);
        let s2 = accept_rx.try_recv().unwrap();
        // Close local send side as well
        {
            let mut st = s2.state.lock().unwrap();
            st.send_fin_requested = true;
            st.send_fin_sent = true;
        }
        let reclaimed = mux.gc_closed_streams();
        assert_eq!(reclaimed, 1);
        assert_eq!(mux.active_stream_count(), 0);

        // Late retransmitted STREAM frame for closed stream 2 must NOT re-spawn it
        mux.on_stream_frame(2, 0, true, Bytes::from_static(b"late"));
        assert_eq!(mux.active_stream_count(), 0);
        assert!(accept_rx.try_recv().is_err());
    }

    #[test]
    fn high_bdp_reorder_head_of_line_autoscales_window_within_bound() {
        let (mut mux, mut accept_rx) = test_mux(4 * 1024 * 1024, 1024 * 1024);
        // First 64 KiB missing (simulated ARQ hole); deliver 700 KiB out of order.
        let chunk = Bytes::from(vec![0x5Au8; 64 * 1024]);
        for i in 1..=11u64 {
            mux.on_stream_frame(2, i * 64 * 1024, false, chunk.clone());
        }
        let s2 = accept_rx.try_recv().unwrap();
        let updates = mux.take_window_updates();
        assert!(
            updates.iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 2, max_offset } if *max_offset > 1024 * 1024)),
            "expected stream WindowUpdate autoscaling during reorder stall, got {:?}",
            updates
        );
        let st = s2.state.lock().unwrap();
        assert!(st.recv_window > 1024 * 1024);
        assert!(st.recv_max_offset <= st.recv_consumed + st.max_recv_window);
    }

    fn offers(mux: &mut StreamMuxer) -> HashMap<u64, u64> {
        let frames = mux.take_window_updates().into_iter();
        frames
            .filter_map(|f| match f {
                Frame::WindowUpdate {
                    stream_id,
                    max_offset,
                } => Some((stream_id, max_offset)),
                _ => None,
            })
            .collect()
    }

    /// Send as much on a stream as it takes, while `reader` reads its first bytes.
    async fn fill(
        mux: &mut StreamMuxer,
        id: u64,
        mut reader: Option<(&mut AdtpStream, usize)>,
    ) -> u64 {
        let chunk = Bytes::from(vec![1; 256 * 1024]);
        let mut sent = 0;
        loop {
            let limit = mux.streams[&id].lock().unwrap().recv_max_offset;
            let room = (limit - sent).min(mux.conn_recv_max_offset - mux.conn_recv_total);
            let n = room.min(chunk.len() as u64);
            if n == 0 {
                return sent;
            }
            mux.on_stream_frame(id, sent, false, chunk.slice(..n as usize));
            sent += n;
            if let Some((stream, left)) = &mut reader
                && *left > 0
            {
                let mut buf = vec![0; n as usize];
                stream.read_exact(&mut buf).await.unwrap();
                *left = left.saturating_sub(buf.len());
            }
            offers(mux);
        }
    }

    /// Paused videos: whether they were read fast before or never, others have to go on.
    #[tokio::test(start_paused = true)]
    async fn streams_nobody_reads_leave_room_for_others() {
        for (read_first, streams) in [(0, 20), (40 << 20, 25)] {
            let (mut mux, _accept_rx) = test_mux(4 << 20, 1 << 20);
            let mut paused = Vec::new();
            for n in 0..streams {
                let mut stream = mux.open_stream();
                let id = stream.stream_id;
                offers(&mut mux);
                let took = fill(&mut mux, id, Some((&mut stream, read_first))).await;
                let least = (read_first as u64).max(1 << 20);
                assert!(took >= least, "{read_first}: stream {n} got {took} bytes");
                paused.push(stream);
                tokio::time::advance(Duration::from_secs(3)).await;
            }
            let held = mux.conn_recv_total - mux.conn_recv_consumed.load(Ordering::Relaxed);
            assert!(held < 64 << 20, "{read_first}: {held} bytes are held");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn window_grows_again_when_others_let_go() {
        let (mut mux, _accept_rx) = test_mux(4 << 20, 1 << 20);
        let mut paused = Vec::new();
        for _ in 0..20 {
            let stream = mux.open_stream();
            offers(&mut mux);
            fill(&mut mux, stream.stream_id, None).await;
            paused.push(stream);
        }
        let mut reading = mux.open_stream();
        let state = mux.streams[&reading.stream_id].clone();
        offers(&mut mux);
        for others_left in [false, true] {
            if others_left {
                paused.clear();
                offers(&mut mux);
            }
            for _ in 0..200 {
                let (at, limit) = {
                    let st = state.lock().unwrap();
                    (st.recv_highwater, st.recv_max_offset)
                };
                let n = (limit - at).min(mux.conn_recv_max_offset - mux.conn_recv_total);
                let n = n.min(256 << 10) as usize;
                assert!(n > 0, "the stream is stuck");
                mux.on_stream_frame(reading.stream_id, at, false, Bytes::from(vec![1; n]));
                reading.read_exact(&mut vec![0; n]).await.unwrap();
                offers(&mut mux);
            }
            let window = state.lock().unwrap().recv_window;
            assert_eq!(window >= 16 << 20, others_left, "{window} bytes");
        }
    }

    /// Idle streams that were offered much hold nothing.
    #[tokio::test(start_paused = true)]
    async fn idle_streams_take_no_window_from_others() {
        let (mut mux, _accept_rx) = test_mux(4 << 20, 1 << 20);
        let _idle: Vec<_> = (0..50).map(|_| mux.open_stream()).collect();
        offers(&mut mux);
        tokio::time::advance(Duration::from_secs(3)).await;
        let stream = mux.open_stream();
        assert_eq!(
            offers(&mut mux).get(&stream.stream_id),
            Some(&OPENING_WINDOW)
        );
    }

    /// A small connection keeps its small windows.
    #[tokio::test]
    async fn opening_window_needs_a_roomy_connection() {
        let (mut mux, _accept_rx) = test_mux(1 << 20, 256 << 10);
        let _stream = mux.open_stream();
        assert!(offers(&mut mux).is_empty());
    }

    #[tokio::test]
    async fn windows_grow_slowly_with_several_sockets() {
        let (mut mux, _accept_rx) = test_mux(4 << 20, 1 << 20);
        mux.grow_windows_slowly();
        let _stream = mux.open_stream();
        assert!(offers(&mut mux).is_empty());
    }

    #[tokio::test]
    async fn window_may_be_offered_before_the_first_data() {
        let (mut mux, mut accept_rx) = test_mux(4 << 20, 1 << 20);
        mux.on_window_update(2, 9 << 20);
        let stream = accept_rx.try_recv().unwrap();
        assert_eq!(stream.state.lock().unwrap().send_peer_max_offset, 9 << 20);
    }
}
