//! ADTP v1 stream multiplexing (`AdtpStream` + `StreamMuxer`):
//! - Implements `AsyncRead + AsyncWrite + Send + Unpin`
//! - Independent half-close (`poll_shutdown` sends only substream `FIN`)
//! - Immediate tail-packet flush on `poll_flush`
//! - Two-level flow-control backpressure (per-stream + connection-level) without HoL blocking
//! - Deficit Round-Robin (DRR) scheduling across ready streams

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::wire::Frame;

/// Internal per-stream state shared between `AdtpStream` handle and `StreamMuxer`.
pub struct StreamState {
    pub stream_id: u64,
    // Receive side
    pub recv_buf: VecDeque<u8>,
    pub reorder: BTreeMap<u64, Bytes>,
    pub recv_next_offset: u64,
    pub recv_consumed: u64,
    pub recv_window: u64,
    pub max_recv_window: u64,
    pub recv_max_offset: u64,
    pub recv_fin_offset: Option<u64>,
    pub pending_window_update: Option<u64>,
    pub read_waker: Option<Waker>,
    // Send side
    pub send_buf: VecDeque<u8>,
    pub send_buf_limit: usize,
    pub send_next_offset: u64,
    pub send_peer_max_offset: u64,
    pub send_fin_requested: bool,
    pub send_fin_sent: bool,
    pub flush_requested: bool,
    pub write_waker: Option<Waker>,
    // Lifecycle
    pub reset_error: Option<u64>,
    pub conn_closed: bool,
    pub handle_dropped: bool,
    pub deficit: usize,
}

impl StreamState {
    pub fn new(stream_id: u64, local_stream_window: u64, peer_stream_window: u64) -> Self {
        let local_win = local_stream_window.max(16 * 1024);
        let scale = if local_win >= 1024 * 1024 { 8 } else { 4 };
        let max_local_win = (local_win.saturating_mul(scale))
            .min(8 * 1024 * 1024)
            .max(local_win);
        let send_limit = (peer_stream_window as usize).clamp(32 * 1024, 8 * 1024 * 1024);
        Self {
            stream_id,
            recv_buf: VecDeque::new(),
            reorder: BTreeMap::new(),
            recv_next_offset: 0,
            recv_consumed: 0,
            recv_window: local_win,
            max_recv_window: max_local_win,
            recv_max_offset: local_win,
            recv_fin_offset: None,
            pending_window_update: None,
            read_waker: None,
            send_buf: VecDeque::new(),
            send_buf_limit: send_limit,
            send_next_offset: 0,
            send_peer_max_offset: peer_stream_window.max(16 * 1024),
            send_fin_requested: false,
            send_fin_sent: false,
            flush_requested: false,
            write_waker: None,
            reset_error: None,
            conn_closed: false,
            handle_dropped: false,
            deficit: 0,
        }
    }

    pub fn is_recv_eof(&self) -> bool {
        self.recv_fin_offset
            .is_some_and(|fin| self.recv_next_offset >= fin)
            && self.recv_buf.is_empty()
    }

    pub fn is_fully_closed(&self) -> bool {
        self.conn_closed
            || self.reset_error.is_some()
            || (self.is_recv_eof() && self.send_fin_sent)
            || (self.handle_dropped && self.send_buf.is_empty() && self.send_fin_sent)
    }

    /// Deliver an incoming `STREAM` frame (may arrive out of order).
    /// Returns `(newly_assembled_bytes, auto_discarded_conn_bytes)`:
    /// - `newly_assembled_bytes`: contiguous bytes buffered into `recv_buf` for `poll_read`.
    /// - `auto_discarded_conn_bytes`: duplicate-free byte high-water advance when `handle_dropped`
    ///   is true so connection-level `conn_recv_consumed` never leaks or deadlocks other streams.
    pub fn on_incoming_data(&mut self, offset: u64, fin: bool, mut data: Bytes) -> (usize, u64) {
        if self.handle_dropped {
            let cap = match self.recv_fin_offset {
                Some(fin_end) => self.recv_max_offset.min(fin_end),
                None => self.recv_max_offset,
            };
            if fin && self.recv_fin_offset.is_none() {
                let fin_end = offset.saturating_add(data.len() as u64);
                if fin_end >= self.recv_consumed && fin_end <= self.recv_max_offset {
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
            return (0, discarded);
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
            if fin_end >= floor && fin_end <= self.recv_max_offset {
                self.recv_fin_offset = Some(fin_end);
            }
        }

        // Enforce receive flow-control window and final FIN offset bounds so out-of-window
        // or post-FIN segments cannot cause unbounded `reorder` memory growth.
        if !data.is_empty() {
            let cap = match self.recv_fin_offset {
                Some(fin_end) => self.recv_max_offset.min(fin_end),
                None => self.recv_max_offset,
            };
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
            if end > self.recv_next_offset {
                if offset <= self.recv_next_offset {
                    let skip = (self.recv_next_offset - offset) as usize;
                    let slice = &data[skip..];
                    self.recv_buf.extend(slice);
                    self.recv_next_offset += slice.len() as u64;
                    added += slice.len();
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
                let slice = &seg[skip..];
                self.recv_buf.extend(slice);
                self.recv_next_offset += slice.len() as u64;
                added += slice.len();
            }
        }

        if (added > 0 || self.is_recv_eof())
            && let Some(w) = self.read_waker.take()
        {
            w.wake();
        }
        (added, 0)
    }

    /// How many bytes this stream can currently emit under peer's stream-level flow-control window.
    pub fn sendable_bytes(&self) -> usize {
        let peer_avail = self.send_peer_max_offset.saturating_sub(self.send_next_offset) as usize;
        self.send_buf.len().min(peer_avail)
    }

    pub fn has_pending_fin(&self) -> bool {
        self.send_fin_requested && !self.send_fin_sent && self.send_buf.is_empty()
    }
}

/// Public multiplexed bidirectional ADTP stream (`AsyncRead + AsyncWrite + Send + Unpin`).
pub struct AdtpStream {
    stream_id: u64,
    state: Arc<Mutex<StreamState>>,
    tx_notify: Arc<Notify>,
    conn_recv_consumed: Arc<AtomicU64>,
    conn_recv_update_threshold: Arc<AtomicU64>,
    live_counter: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl AdtpStream {
    pub(crate) fn new(
        stream_id: u64,
        state: Arc<Mutex<StreamState>>,
        tx_notify: Arc<Notify>,
        conn_recv_consumed: Arc<AtomicU64>,
        conn_recv_update_threshold: Arc<AtomicU64>,
    ) -> Self {
        Self {
            stream_id,
            state,
            tx_notify,
            conn_recv_consumed,
            conn_recv_update_threshold,
            live_counter: None,
        }
    }

    pub(crate) fn attach_live_counter(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        counter.fetch_add(1, Ordering::Relaxed);
        self.live_counter = Some(counter);
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

impl Drop for AdtpStream {
    fn drop(&mut self) {
        if let Some(counter) = self.live_counter.take() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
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
            st.recv_buf = VecDeque::new();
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
                st.send_fin_requested = true;
                st.flush_requested = true;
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
            let to_read = buf.remaining().min(st.recv_buf.len());
            let (head, tail) = st.recv_buf.as_slices();
            if to_read <= head.len() {
                buf.put_slice(&head[..to_read]);
            } else {
                buf.put_slice(head);
                buf.put_slice(&tail[..to_read - head.len()]);
            }
            st.recv_buf.drain(..to_read);
            st.recv_consumed += to_read as u64;
            let prev_conn = self
                .conn_recv_consumed
                .fetch_add(to_read as u64, Ordering::Relaxed);
            let new_conn = prev_conn.saturating_add(to_read as u64);
            let mut should_notify =
                new_conn >= self.conn_recv_update_threshold.load(Ordering::Relaxed);

            // Emit per-stream WINDOW_UPDATE when 25% of the window has been consumed
            // (75% remaining), with bounded auto-tuning for high-BDP clean links.
            let remaining_win = st.recv_max_offset.saturating_sub(st.recv_consumed);
            if remaining_win <= (st.recv_window * 3) / 4 {
                if st.recv_window < st.max_recv_window && st.recv_consumed >= st.recv_window / 4 {
                    st.recv_window = (st.recv_window * 2).min(st.max_recv_window);
                }
                let new_max = st.recv_consumed + st.recv_window;
                if new_max > st.recv_max_offset {
                    st.recv_max_offset = new_max;
                    st.pending_window_update = Some(new_max);
                    should_notify = true;
                }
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
        if st.is_recv_eof() || st.conn_closed {
            return Poll::Ready(Ok(()));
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
                "adtp connection closed",
            )));
        }
        if let Some(code) = st.reset_error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("stream {} reset with code {code}", st.stream_id),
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
        st.send_buf.extend(&buf[..n]);
        drop(st);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock().unwrap();
        if st.conn_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "adtp connection closed",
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
    conn_recv_max_offset: u64,
    conn_recv_consumed: Arc<AtomicU64>,
    conn_recv_update_threshold: Arc<AtomicU64>,
    conn_send_offset: u64,
    conn_send_max_offset: u64,
    streams: BTreeMap<u64, Arc<Mutex<StreamState>>>,
    closed_peer_streams: HashSet<u64>,
    closed_peer_watermark: u64,
    drr_queue: VecDeque<u64>,
    tx_notify: Arc<Notify>,
    accept_tx: mpsc::UnboundedSender<AdtpStream>,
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
        let max_conn_win = (conn_win.saturating_mul(4))
            .min(16 * 1024 * 1024)
            .max(conn_win);
        let init_threshold = conn_win / 4;
        Self {
            is_client,
            // Client-initiated streams are even (2, 4, ...); server-initiated are odd (1, 3, ...).
            next_local_stream_id: if is_client { 2 } else { 1 },
            local_stream_window: local_stream_window.max(16 * 1024),
            peer_stream_window: peer_stream_window.max(16 * 1024),
            local_conn_window: conn_win,
            max_conn_window: max_conn_win,
            conn_recv_max_offset: conn_win,
            conn_recv_consumed: Arc::new(AtomicU64::new(0)),
            conn_recv_update_threshold: Arc::new(AtomicU64::new(init_threshold)),
            conn_send_offset: 0,
            conn_send_max_offset: peer_conn_window.max(64 * 1024),
            streams: BTreeMap::new(),
            closed_peer_streams: HashSet::new(),
            closed_peer_watermark: 0,
            drr_queue: VecDeque::new(),
            tx_notify,
            accept_tx,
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
            if st.is_fully_closed() && st.pending_window_update.is_none() {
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
                self.record_closed_peer_stream(*id);
            }
        }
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
        let state = Arc::new(Mutex::new(StreamState::new(
            id,
            self.local_stream_window,
            self.peer_stream_window,
        )));
        self.streams.insert(id, state.clone());
        self.drr_queue.push_back(id);
        AdtpStream::new(
            id,
            state,
            self.tx_notify.clone(),
            self.conn_recv_consumed.clone(),
            self.conn_recv_update_threshold.clone(),
        )
    }

    /// Open a new locally initiated stream pre-populated with 0-RTT initial bytes,
    /// returning `(AdtpStream, Frame::Stream)` to piggyback inside `CLIENT_HELLO`.
    pub fn open_stream_with_early_data(&mut self, initial_data: Bytes, fin: bool) -> (AdtpStream, Frame) {
        let id = self.next_local_stream_id;
        self.next_local_stream_id += 2;
        let mut st = StreamState::new(id, self.local_stream_window, self.peer_stream_window);
        st.send_next_offset = initial_data.len() as u64;
        if fin {
            st.send_fin_requested = true;
            st.send_fin_sent = true;
        }
        self.conn_send_offset += initial_data.len() as u64;
        let state = Arc::new(Mutex::new(st));
        self.streams.insert(id, state.clone());
        self.drr_queue.push_back(id);
        let stream = AdtpStream::new(
            id,
            state,
            self.tx_notify.clone(),
            self.conn_recv_consumed.clone(),
            self.conn_recv_update_threshold.clone(),
        );
        let frame = Frame::Stream {
            stream_id: id,
            offset: 0,
            fin,
            data: initial_data,
        };
        (stream, frame)
    }

    /// Handle an incoming `STREAM` frame, auto-creating peer-initiated streams.
    pub fn on_stream_frame(&mut self, stream_id: u64, offset: u64, fin: bool, data: Bytes) {
        if stream_id == 0 {
            return;
        }
        let state = if let Some(s) = self.streams.get(&stream_id) {
            s.clone()
        } else {
            if !self.is_peer_initiated(stream_id) || self.is_peer_stream_closed(stream_id) {
                return;
            }
            let s = Arc::new(Mutex::new(StreamState::new(
                stream_id,
                self.local_stream_window,
                self.peer_stream_window,
            )));
            self.streams.insert(stream_id, s.clone());
            self.drr_queue.push_back(stream_id);
            let handle = AdtpStream::new(
                stream_id,
                s.clone(),
                self.tx_notify.clone(),
                self.conn_recv_consumed.clone(),
                self.conn_recv_update_threshold.clone(),
            );
            let _ = self.accept_tx.send(handle);
            s
        };

        let mut st = state.lock().unwrap();
        let (_added, discarded) = st.on_incoming_data(offset, fin, data);
        drop(st);
        if discarded > 0 {
            let prev = self
                .conn_recv_consumed
                .fetch_add(discarded, Ordering::Relaxed);
            if prev.saturating_add(discarded)
                >= self.conn_recv_update_threshold.load(Ordering::Relaxed)
            {
                self.tx_notify.notify_one();
            }
        }
    }

    pub fn on_stream_reset(&mut self, stream_id: u64, error_code: u64) {
        if let Some(s) = self.streams.get(&stream_id) {
            let mut st = s.lock().unwrap();
            st.reset_error = Some(error_code);
            if let Some(w) = st.read_waker.take() {
                w.wake();
            }
            if let Some(w) = st.write_waker.take() {
                w.wake();
            }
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
        } else if let Some(s) = self.streams.get(&stream_id) {
            let mut st = s.lock().unwrap();
            if max_offset > st.send_peer_max_offset {
                st.send_peer_max_offset = max_offset;
                let advertised = max_offset.saturating_sub(st.send_next_offset) as usize;
                st.send_buf_limit = st
                    .send_buf_limit
                    .max(advertised.clamp(32 * 1024, 8 * 1024 * 1024));
                if let Some(w) = st.write_waker.take() {
                    w.wake();
                }
            }
        }
    }

    /// Collect any pending `WINDOW_UPDATE` frames (both connection-level and per-stream).
    pub fn take_window_updates(&mut self) -> Vec<Frame> {
        let mut updates = Vec::new();
        let consumed = self.conn_recv_consumed.load(Ordering::Relaxed);
        if self.conn_recv_max_offset.saturating_sub(consumed) <= (self.local_conn_window * 3) / 4 {
            if self.local_conn_window < self.max_conn_window && consumed >= self.local_conn_window / 2
            {
                self.local_conn_window = (self.local_conn_window * 2).min(self.max_conn_window);
            }
            let new_max = consumed + self.local_conn_window;
            if new_max > self.conn_recv_max_offset {
                self.conn_recv_max_offset = new_max;
                let next_threshold =
                    new_max.saturating_sub((self.local_conn_window * 3) / 4);
                self.conn_recv_update_threshold
                    .store(next_threshold, Ordering::Relaxed);
                updates.push(Frame::WindowUpdate {
                    stream_id: 0,
                    max_offset: new_max,
                });
            }
        }
        for s in self.streams.values() {
            let mut st = s.lock().unwrap();
            if let Some(max_off) = st.pending_window_update.take() {
                updates.push(Frame::WindowUpdate {
                    stream_id: st.stream_id,
                    max_offset: max_off,
                });
            }
        }
        updates
    }

    /// Deficit Round-Robin (DRR) scheduler: pop the next `STREAM` frame up to `max_data_len`.
    /// Streams blocked on their own per-stream window are skipped without stalling other streams.
    pub fn pop_next_stream_frame(&mut self, max_data_len: usize) -> Option<Frame> {
        if max_data_len == 0 || self.drr_queue.is_empty() {
            return None;
        }
        let conn_avail = self
            .conn_send_max_offset
            .saturating_sub(self.conn_send_offset) as usize;
        let count = self.drr_queue.len();

        for _ in 0..count {
            let id = self.drr_queue.pop_front()?;
            let Some(st_arc) = self.streams.get(&id).cloned() else {
                continue;
            };
            let mut st = st_arc.lock().unwrap();
            if st.reset_error.is_some() || st.conn_closed {
                continue;
            }

            let stream_avail = st.sendable_bytes();
            let can_send = stream_avail.min(conn_avail).min(max_data_len);

            if can_send > 0 {
                let offset = st.send_next_offset;
                let mut payload = Vec::with_capacity(can_send);
                let (head, tail) = st.send_buf.as_slices();
                if can_send <= head.len() {
                    payload.extend_from_slice(&head[..can_send]);
                } else {
                    payload.extend_from_slice(head);
                    payload.extend_from_slice(&tail[..can_send - head.len()]);
                }
                st.send_buf.drain(..can_send);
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
                let keep = !st.is_fully_closed();
                drop(st);
                if keep {
                    self.drr_queue.push_back(id);
                }
                return Some(Frame::Stream {
                    stream_id: id,
                    offset,
                    fin,
                    data: Bytes::from(payload),
                });
            } else if st.has_pending_fin() {
                let offset = st.send_next_offset;
                st.send_fin_sent = true;
                st.flush_requested = false;
                let keep = !st.is_fully_closed();
                drop(st);
                if keep {
                    self.drr_queue.push_back(id);
                }
                return Some(Frame::Stream {
                    stream_id: id,
                    offset,
                    fin: true,
                    data: Bytes::new(),
                });
            } else {
                let keep = !st.is_fully_closed();
                drop(st);
                if keep {
                    self.drr_queue.push_back(id);
                }
            }
        }
        None
    }

    /// True if any active stream in `drr_queue` has sendable bytes or a pending FIN.
    pub fn has_sendable_data(&self) -> bool {
        if self.drr_queue.is_empty() {
            return false;
        }
        let conn_avail = self
            .conn_send_max_offset
            .saturating_sub(self.conn_send_offset);
        self.drr_queue.iter().any(|id| {
            self.streams.get(id).is_some_and(|s| {
                let st = s.lock().unwrap();
                !st.conn_closed
                    && st.reset_error.is_none()
                    && ((conn_avail > 0 && st.sendable_bytes() > 0) || st.has_pending_fin())
            })
        })
    }

    /// Mark all streams as closed and wake all pending readers/writers.
    pub fn close_all(&mut self) {
        for s in self.streams.values() {
            let mut st = s.lock().unwrap();
            st.conn_closed = true;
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
    use super::*;
    use tokio::io::AsyncReadExt;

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
        let got: Vec<u8> = st.recv_buf.drain(..).collect();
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
        assert!(updates.iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 0, .. })));
        // Pop automatic FIN emitted by dropped stream, then GC reclaims it completely
        let fin_frame = mux.pop_next_stream_frame(1200);
        assert!(matches!(fin_frame, Some(Frame::Stream { stream_id: 2, fin: true, .. })));
        assert_eq!(mux.gc_closed_streams(), 1);
        assert_eq!(mux.active_stream_count(), 0);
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
        let mut mux = StreamMuxer::new(false, 64 * 1024, 64 * 1024, 64 * 1024, 64 * 1024, tx_notify.clone(), accept_tx);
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
        assert!(updates.iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 0, .. })));
    }

    #[test]
    fn gc_closed_streams_reclaims_memory_and_blocks_recreation() {
        let tx_notify = Arc::new(Notify::new());
        let (accept_tx, mut accept_rx) = mpsc::unbounded_channel();
        let mut mux = StreamMuxer::new(false, 64 * 1024, 64 * 1024, 16 * 1024, 16 * 1024, tx_notify, accept_tx);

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
}
