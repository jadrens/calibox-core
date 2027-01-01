// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/mux/{frame,session,stream}.go (GPL-3.0).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use async_trait::async_trait;
use calibox_transport::udp::{Datagram, DatagramRecv, DatagramSend, same_reply_family};
use calibox_transport::{AddressFormat, Target};
use parking_lot::Mutex;
use rand::Rng;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};

pub const FRAME_DATA: u8 = 0x00;
pub const FRAME_OPEN: u8 = 0x01;
pub const FRAME_FIN: u8 = 0x02;
pub const FRAME_RESET: u8 = 0x03;
pub const FRAME_WINDOW: u8 = 0x04;
pub const FRAME_DGRAM: u8 = 0x05;
pub const FRAME_PING: u8 = 0x06;
pub const FRAME_PONG: u8 = 0x07;

pub const KIND_STREAM: u8 = 0x00;
pub const KIND_DATAGRAM: u8 = 0x01;
pub const KIND_EXPOSE: u8 = 0x02;

pub const HEADER_SIZE: usize = 7;
pub const MAX_PAYLOAD: usize = 16 * 1024;
pub const INITIAL_WINDOW: usize = 256 * 1024;
pub const MAX_WINDOW: usize = 16 * 1024 * 1024;
pub const MAX_STREAMS: usize = 1024;
const BATCH_SIZE: usize = 64 * 1024;
const DGRAM_QUEUE: usize = 64 * 1024;
const MAX_URGENT: usize = 1024 * 1024;
const ACCEPT_BACKLOG: usize = 256;
const DGRAM_BACKLOG: usize = 128;
const TICK_MIN: Duration = Duration::from_secs(10);
const PROBE_AFTER_NS: i64 = 10_000_000_000;
const SILENT_PING_NS: i64 = 120_000_000_000;
const PONG_TIMEOUT_NS: i64 = 30_000_000_000;
const RETIRE_AFTER_NS: i64 = 60_000_000_000;

struct StreamEntry {
    is_dgram: bool,
    buf: VecDeque<u8>,
    unacked: usize,
    window: usize,
    epoch_ns: i64,
    credit: usize,
    out: VecDeque<u8>,
    queued: bool,
    fin_sent: bool,
    fin_deferred: bool,
    fin_recv: bool,
    reset_recv: bool,
    closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    dgram_tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl StreamEntry {
    fn new(now_ns: i64, dgram_tx: Option<mpsc::Sender<Vec<u8>>>) -> Self {
        Self {
            is_dgram: dgram_tx.is_some(),
            buf: VecDeque::new(),
            unacked: 0,
            window: INITIAL_WINDOW,
            epoch_ns: now_ns,
            credit: INITIAL_WINDOW,
            out: VecDeque::new(),
            queued: false,
            fin_sent: false,
            fin_deferred: false,
            fin_recv: false,
            reset_recv: false,
            closed: false,
            read_waker: None,
            write_waker: None,
            dgram_tx,
        }
    }

    fn wake_all(&mut self) -> (Option<Waker>, Option<Waker>) {
        (self.read_waker.take(), self.write_waker.take())
    }
}

struct SessionState {
    streams: HashMap<u32, Arc<Mutex<StreamEntry>>>,
    ready_queue: VecDeque<(u32, Arc<Mutex<StreamEntry>>)>,
    urgent: Vec<u8>,
    next_id: u32,
    err: Option<String>,
    retired: bool,
    empty_since_ns: i64,
}

pub enum IncomingStream {
    Stream {
        id: u32,
        addr: Vec<u8>,
        stream: MuxStream,
    },
    Datagram {
        id: u32,
        dgrams: ServerMuxDatagrams,
    },
}

pub struct MuxSession {
    origin: Instant,
    client: bool,
    state: Mutex<SessionState>,
    writer_wake: Notify,
    done_notify: Notify,
    closed_flag: AtomicBool,
    rtt_ns: AtomicI64,
    last_recv_ns: AtomicI64,
    pinged_ns: AtomicI64,
    busy: AtomicBool,
    closing_ping_ns: AtomicI64,
    opened_total: AtomicU64,
}

impl MuxSession {
    pub fn client<S>(conn: S) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (sess, _rx) = Self::spawn(conn, true, false);
        sess
    }

    pub fn server<S>(conn: S) -> (Arc<Self>, mpsc::Receiver<IncomingStream>)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (sess, rx) = Self::spawn(conn, false, true);
        (sess, rx.expect("server accepts streams"))
    }

    fn spawn<S>(
        conn: S,
        client: bool,
        accept: bool,
    ) -> (Arc<Self>, Option<mpsc::Receiver<IncomingStream>>)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let origin = Instant::now();
        let now_ns = Self::INITIAL_OFFSET_NS;
        let (accept_tx, accept_rx) = if accept {
            let (tx, rx) = mpsc::channel(ACCEPT_BACKLOG);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let sess = Arc::new(Self {
            origin,
            client,
            state: Mutex::new(SessionState {
                streams: HashMap::new(),
                ready_queue: VecDeque::new(),
                urgent: Vec::with_capacity(4096),
                next_id: if client { 1 } else { 2 },
                err: None,
                retired: false,
                empty_since_ns: now_ns,
            }),
            writer_wake: Notify::new(),
            done_notify: Notify::new(),
            closed_flag: AtomicBool::new(false),
            rtt_ns: AtomicI64::new(0),
            last_recv_ns: AtomicI64::new(now_ns),
            pinged_ns: AtomicI64::new(0),
            busy: AtomicBool::new(false),
            closing_ping_ns: AtomicI64::new(0),
            opened_total: AtomicU64::new(0),
        });

        let (reader, writer) = tokio::io::split(conn);

        let s_read = Arc::clone(&sess);
        tokio::spawn(async move {
            s_read.read_loop(reader, accept_tx).await;
        });

        let s_write = Arc::clone(&sess);
        tokio::spawn(async move {
            s_write.write_loop(writer).await;
        });

        let s_keep = Arc::clone(&sess);
        tokio::spawn(async move {
            s_keep.keepalive_loop().await;
        });

        (sess, accept_rx)
    }

    const INITIAL_OFFSET_NS: i64 = 3_600_000_000_000;

    #[inline]
    fn now_ns(&self) -> i64 {
        Self::INITIAL_OFFSET_NS.saturating_add(self.origin.elapsed().as_nanos() as i64)
    }

    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    pub fn is_usable(&self) -> bool {
        if self.is_closed() {
            return false;
        }
        let now = self.now_ns();
        let mut st = self.state.lock();
        st.err.is_none()
            && !self.check_retire_locked(&mut st, now)
            && st.streams.len() < MAX_STREAMS
    }

    fn check_retire_locked(&self, st: &mut SessionState, now_ns: i64) -> bool {
        if self.client && !st.retired {
            let silent =
                now_ns.saturating_sub(self.last_recv_ns.load(Ordering::Relaxed)) > RETIRE_AFTER_NS;
            let idle_empty =
                st.streams.is_empty() && now_ns.saturating_sub(st.empty_since_ns) > RETIRE_AFTER_NS;
            let many_opened = self.opened_total.load(Ordering::Relaxed) >= 256;
            if silent || idle_empty || many_opened {
                st.retired = true;
            }
        }
        st.retired
    }

    pub fn open_stream(self: &Arc<Self>, addr: &[u8]) -> Result<MuxStream> {
        ensure!(
            addr.len() < MAX_PAYLOAD,
            "sudoku mux: open address too long"
        );
        let (id, entry) = self.open_raw(KIND_STREAM, addr, false)?;
        Ok(MuxStream {
            sess: Arc::clone(self),
            id,
            entry,
        })
    }

    pub fn open_datagram(self: &Arc<Self>, target: Target) -> Result<MuxDatagrams> {
        let (id, entry, rx) = self.open_raw_with_dgram(KIND_DATAGRAM, &[])?;
        Ok(MuxDatagrams::new(Arc::clone(self), id, entry, rx, target))
    }

    fn open_raw(
        self: &Arc<Self>,
        kind: u8,
        addr: &[u8],
        with_dgram: bool,
    ) -> Result<(u32, Arc<Mutex<StreamEntry>>)> {
        let (id, entry, _) = self.open_inner(kind, addr, with_dgram)?;
        Ok((id, entry))
    }

    #[allow(clippy::type_complexity)]
    fn open_raw_with_dgram(
        self: &Arc<Self>,
        kind: u8,
        addr: &[u8],
    ) -> Result<(u32, Arc<Mutex<StreamEntry>>, mpsc::Receiver<Vec<u8>>)> {
        let (id, entry, rx) = self.open_inner(kind, addr, true)?;
        Ok((id, entry, rx.expect("dgram receiver")))
    }

    #[allow(clippy::type_complexity)]
    fn open_inner(
        self: &Arc<Self>,
        kind: u8,
        addr: &[u8],
        with_dgram: bool,
    ) -> Result<(
        u32,
        Arc<Mutex<StreamEntry>>,
        Option<mpsc::Receiver<Vec<u8>>>,
    )> {
        let now = self.now_ns();
        let end_now;
        let (dgram_tx, dgram_rx) = if with_dgram {
            let (tx, rx) = mpsc::channel(DGRAM_BACKLOG);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let (id, entry) = {
            let mut st = self.state.lock();
            if st.err.is_some()
                || self.check_retire_locked(&mut st, now)
                || st.streams.len() >= MAX_STREAMS
                || st.next_id > u32::MAX - 2
            {
                end_now = st.err.is_none() && st.streams.is_empty();
                let msg = st
                    .err
                    .clone()
                    .unwrap_or_else(|| "sudoku mux: session retired or full".to_owned());
                drop(st);
                if end_now {
                    self.begin_graceful_end();
                }
                bail!("{msg}");
            }
            let id = st.next_id;
            st.next_id += 2;
            let entry = Arc::new(Mutex::new(StreamEntry::new(now, dgram_tx)));
            st.streams.insert(id, Arc::clone(&entry));
            append_frame(&mut st.urgent, FRAME_OPEN, id, &[kind], addr);
            (id, entry)
        };
        self.opened_total.fetch_add(1, Ordering::Relaxed);
        self.writer_wake.notify_one();
        Ok((id, entry, dgram_rx))
    }

    pub fn close(&self) {
        self.fail("sudoku mux: session closed");
    }

    fn fail(&self, reason: &str) {
        let mut wakers = Vec::new();
        {
            let mut st = self.state.lock();
            if st.err.is_some() {
                return;
            }
            st.err = Some(reason.to_owned());
            self.closed_flag.store(true, Ordering::Release);
            st.ready_queue.clear();
            for entry in st.streams.values() {
                let mut e = entry.lock();
                e.dgram_tx = None;
                let (rw, ww) = e.wake_all();
                if let Some(w) = rw {
                    wakers.push(w);
                }
                if let Some(w) = ww {
                    wakers.push(w);
                }
            }
        }
        for w in wakers {
            w.wake();
        }
        self.writer_wake.notify_waiters();
        self.done_notify.notify_waiters();
    }

    fn remove_stream(&self, id: u32) {
        let now = self.now_ns();
        let end_now = {
            let mut st = self.state.lock();
            st.streams.remove(&id);
            if st.streams.is_empty() {
                st.empty_since_ns = now;
            }
            st.retired && st.streams.is_empty() && st.err.is_none()
        };
        if end_now {
            self.begin_graceful_end();
        }
    }

    fn begin_graceful_end(&self) {
        let now = self.now_ns();
        if self
            .closing_ping_ns
            .compare_exchange(0, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.send_ping(now);
        }
    }

    fn control(&self, typ: u8, id: u32, a: &[u8], b: &[u8]) {
        let abusive = {
            let mut st = self.state.lock();
            if st.err.is_some() {
                return;
            }
            append_frame(&mut st.urgent, typ, id, a, b);
            st.urgent.len() > MAX_URGENT
        };
        if abusive {
            self.fail("sudoku mux: abusive control queue overflow");
            return;
        }
        self.writer_wake.notify_one();
    }

    fn queue_datagram(&self, id: u32, payload: &[u8]) -> Result<()> {
        ensure!(
            payload.len() <= MAX_PAYLOAD,
            "sudoku mux: datagram exceeds {MAX_PAYLOAD} bytes"
        );
        {
            let mut st = self.state.lock();
            if let Some(err) = &st.err {
                bail!("{err}");
            }
            if st.urgent.len() < DGRAM_QUEUE {
                append_frame(&mut st.urgent, FRAME_DGRAM, id, payload, &[]);
            }
        }
        self.writer_wake.notify_one();
        Ok(())
    }

    fn has_pending_writes(&self) -> bool {
        let st = self.state.lock();
        st.err.is_none() && (!st.urgent.is_empty() || !st.ready_queue.is_empty())
    }

    fn schedule(&self, id: u32, entry: &Arc<Mutex<StreamEntry>>) {
        let mut st = self.state.lock();
        if st.err.is_some() {
            return;
        }
        {
            let mut e = entry.lock();
            if e.queued
                || e.out.is_empty()
                || e.credit == 0
                || e.reset_recv
                || (e.closed && !e.fin_deferred)
            {
                return;
            }
            e.queued = true;
        }
        st.ready_queue.push_back((id, Arc::clone(entry)));
        drop(st);
        self.writer_wake.notify_one();
    }

    fn probe_before_write(&self) {
        let now = self.now_ns();
        let pinged = self.pinged_ns.load(Ordering::Relaxed);
        let recv = self.last_recv_ns.load(Ordering::Relaxed);
        if pinged == 0 || now.saturating_sub(recv) > PROBE_AFTER_NS {
            self.ping_if_answered(now);
        }
    }

    fn ping_if_answered(&self, now: i64) {
        if self.pinged_ns.load(Ordering::Relaxed) <= self.last_recv_ns.load(Ordering::Relaxed) {
            self.send_ping(now);
        }
    }

    fn send_ping(&self, now: i64) {
        self.pinged_ns.store(now, Ordering::Relaxed);
        let payload = (now as u64).to_be_bytes();
        self.control(FRAME_PING, 0, &payload, &[]);
    }

    fn sample_rtt(&self, elapsed_ns: i64) {
        let sample = elapsed_ns.max(1);
        let old = self.rtt_ns.load(Ordering::Relaxed);
        let next = if old == 0 {
            sample
        } else {
            (7 * old + sample) / 8
        };
        self.rtt_ns.store(next, Ordering::Relaxed);
    }

    fn gather_batch(&self, dst: &mut Vec<u8>) -> Vec<Waker> {
        let mut wakers = Vec::new();
        let mut finished_deferred = Vec::new();
        let now = self.now_ns();
        let end_now = {
            let mut st = self.state.lock();
            if st.err.is_some() {
                return wakers;
            }
            dst.extend_from_slice(&st.urgent);
            st.urgent.clear();
            let limit = dst.len() + BATCH_SIZE;
            while dst.len() < limit {
                let Some((id, entry)) = st.ready_queue.pop_front() else {
                    break;
                };
                let more = {
                    let mut e = entry.lock();
                    if e.reset_recv || (e.closed && !e.fin_deferred) {
                        e.queued = false;
                        false
                    } else {
                        let take = e.out.len().min(e.credit).min(MAX_PAYLOAD);
                        if take > 0 {
                            dst.push(FRAME_DATA);
                            dst.extend_from_slice(&id.to_be_bytes());
                            dst.extend_from_slice(&(take as u16).to_be_bytes());
                            let (a, b) = e.out.as_slices();
                            if a.len() >= take {
                                dst.extend_from_slice(&a[..take]);
                            } else {
                                dst.extend_from_slice(a);
                                dst.extend_from_slice(&b[..take - a.len()]);
                            }
                            e.out.drain(..take);
                            e.credit -= take;
                            if let Some(w) = e.write_waker.take() {
                                wakers.push(w);
                            }
                        }
                        if e.fin_deferred && e.out.is_empty() {
                            e.fin_deferred = false;
                            append_frame(dst, FRAME_FIN, id, &[], &[]);
                            finished_deferred.push(id);
                        }
                        let still_ready = !e.out.is_empty() && e.credit > 0;
                        e.queued = still_ready;
                        still_ready
                    }
                };
                if more {
                    st.ready_queue.push_back((id, entry));
                }
            }
            if !finished_deferred.is_empty() {
                for id in finished_deferred {
                    st.streams.remove(&id);
                }
                if st.streams.is_empty() {
                    st.empty_since_ns = now;
                }
                st.retired && st.streams.is_empty() && st.err.is_none()
            } else {
                false
            }
        };
        if end_now {
            self.begin_graceful_end();
        }
        wakers
    }

    async fn write_loop<W: AsyncWrite + Unpin>(self: &Arc<Self>, mut writer: W) {
        let mut buf = Vec::with_capacity(BATCH_SIZE);
        loop {
            let notified = self.writer_wake.notified();
            let closed = self.done_notify.notified();
            tokio::pin!(notified);
            tokio::pin!(closed);
            notified.as_mut().enable();
            closed.as_mut().enable();
            if self.is_closed() {
                let _ = writer.shutdown().await;
                return;
            }
            if self.has_pending_writes() {
                self.probe_before_write();
                loop {
                    buf.clear();
                    let wakers = self.gather_batch(&mut buf);
                    for w in wakers {
                        w.wake();
                    }
                    if buf.is_empty() {
                        break;
                    }
                    if let Err(e) = writer.write_all(&buf).await {
                        self.fail(&format!("sudoku mux write error: {e}"));
                        return;
                    }
                }
                if let Err(e) = writer.flush().await {
                    self.fail(&format!("sudoku mux flush error: {e}"));
                    return;
                }
                if buf.capacity() > 4 * BATCH_SIZE {
                    buf = Vec::with_capacity(BATCH_SIZE);
                }
                continue;
            }
            tokio::select! {
                _ = notified => {}
                _ = closed => {
                    let _ = writer.shutdown().await;
                    return;
                }
            }
        }
    }

    async fn read_loop<R: AsyncRead + Unpin>(
        self: &Arc<Self>,
        mut reader: R,
        accept_tx: Option<mpsc::Sender<IncomingStream>>,
    ) {
        let mut hdr = [0u8; HEADER_SIZE];
        let mut payload = vec![0u8; MAX_PAYLOAD];
        loop {
            if let Err(e) = reader.read_exact(&mut hdr).await {
                self.fail(&format!("sudoku mux read closed: {e}"));
                return;
            }
            let typ = hdr[0];
            let id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
            if len > MAX_PAYLOAD {
                self.fail("sudoku mux: frame exceeds max payload");
                return;
            }
            if len > 0
                && let Err(e) = reader.read_exact(&mut payload[..len]).await
            {
                self.fail(&format!("sudoku mux payload EOF: {e}"));
                return;
            }
            let now = self.now_ns();
            self.last_recv_ns.store(now, Ordering::Relaxed);
            if let Err(msg) = self.handle_frame(typ, id, &payload[..len], now, &accept_tx) {
                self.fail(msg);
                return;
            }
        }
    }

    fn handle_frame(
        self: &Arc<Self>,
        typ: u8,
        id: u32,
        p: &[u8],
        now_ns: i64,
        accept_tx: &Option<mpsc::Sender<IncomingStream>>,
    ) -> std::result::Result<(), &'static str> {
        if typ != FRAME_PING && typ != FRAME_PONG {
            self.busy.store(true, Ordering::Relaxed);
        }
        match typ {
            FRAME_PING => {
                if id != 0 || p.len() != 8 {
                    return Err("sudoku mux: invalid ping frame");
                }
                self.control(FRAME_PONG, 0, p, &[]);
                return Ok(());
            }
            FRAME_PONG => {
                if id != 0 || p.len() != 8 {
                    return Err("sudoku mux: invalid pong frame");
                }
                let sent = u64::from_be_bytes(p.try_into().unwrap()) as i64;
                self.sample_rtt(now_ns.saturating_sub(sent));
                let closing = self.closing_ping_ns.load(Ordering::Acquire);
                if closing != 0 && sent == closing {
                    return Err("sudoku mux: retired session finished");
                }
                return Ok(());
            }
            FRAME_OPEN => {
                let Some(tx) = accept_tx else {
                    return Err("sudoku mux: unexpected peer open frame");
                };
                let our_parity = if self.client { 1 } else { 0 };
                if id == 0 || (id & 1) == our_parity || p.is_empty() {
                    return Err("sudoku mux: invalid open stream id or empty payload");
                }
                let kind = p[0];
                if kind == KIND_DATAGRAM && p.len() > 1 {
                    return Err("sudoku mux: non-empty datagram stream open address");
                }
                if kind >= KIND_EXPOSE {
                    self.control(FRAME_RESET, id, &[], &[]);
                    return Ok(());
                }
                let (dgram_tx, dgram_rx) = if kind == KIND_DATAGRAM {
                    let (dtx, drx) = mpsc::channel(DGRAM_BACKLOG);
                    (Some(dtx), Some(drx))
                } else {
                    (None, None)
                };
                let entry = Arc::new(Mutex::new(StreamEntry::new(now_ns, dgram_tx)));
                {
                    let mut st = self.state.lock();
                    if st.streams.contains_key(&id) {
                        return Err("sudoku mux: duplicate stream id");
                    }
                    if st.streams.len() >= MAX_STREAMS {
                        drop(st);
                        self.control(FRAME_RESET, id, &[], &[]);
                        return Ok(());
                    }
                    st.streams.insert(id, Arc::clone(&entry));
                }
                let incoming = if let Some(rx) = dgram_rx {
                    IncomingStream::Datagram {
                        id,
                        dgrams: ServerMuxDatagrams::new(self, id, entry, rx),
                    }
                } else {
                    IncomingStream::Stream {
                        id,
                        addr: p[1..].to_vec(),
                        stream: MuxStream {
                            sess: Arc::clone(self),
                            id,
                            entry,
                        },
                    }
                };
                let _ = tx.try_send(incoming);
                return Ok(());
            }
            _ => {}
        }

        if typ >= 0x80 {
            return Ok(());
        }
        if typ > FRAME_PONG {
            return Err("sudoku mux: reserved frame type");
        }

        let entry = {
            let st = self.state.lock();
            st.streams.get(&id).cloned()
        };
        let Some(entry) = entry else {
            return Ok(());
        };

        match typ {
            FRAME_DATA => {
                let waker = {
                    let mut e = entry.lock();
                    if e.is_dgram {
                        return Err("sudoku mux: data frame on datagram stream");
                    }
                    if e.fin_recv {
                        return Err("sudoku mux: data frame after fin");
                    }
                    if e.closed {
                        return Ok(());
                    }
                    if e.buf
                        .len()
                        .saturating_add(e.unacked)
                        .saturating_add(p.len())
                        > e.window
                    {
                        return Err("sudoku mux: stream receive window exceeded");
                    }
                    e.buf.extend(p);
                    e.read_waker.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            }
            FRAME_FIN => {
                let (waker, remove) = {
                    let mut e = entry.lock();
                    e.fin_recv = true;
                    e.dgram_tx = None;
                    (e.read_waker.take(), e.fin_sent && !e.fin_deferred)
                };
                if let Some(w) = waker {
                    w.wake();
                }
                if remove {
                    self.remove_stream(id);
                }
            }
            FRAME_RESET => {
                let (rw, ww) = {
                    let mut e = entry.lock();
                    e.reset_recv = true;
                    e.fin_deferred = false;
                    e.out.clear();
                    e.dgram_tx = None;
                    e.wake_all()
                };
                if let Some(w) = rw {
                    w.wake();
                }
                if let Some(w) = ww {
                    w.wake();
                }
                self.remove_stream(id);
            }
            FRAME_WINDOW => {
                if p.len() != 4 {
                    return Err("sudoku mux: invalid window frame");
                }
                let inc = u32::from_be_bytes(p.try_into().unwrap()) as usize;
                let (waker, schedule_now) = {
                    let mut e = entry.lock();
                    if e.is_dgram {
                        return Err("sudoku mux: window frame on datagram stream");
                    }
                    let Some(next_credit) = e.credit.checked_add(inc) else {
                        return Err("sudoku mux: window credit overflow");
                    };
                    if next_credit > MAX_WINDOW * 2 {
                        return Err("sudoku mux: window credit exceeds ceiling");
                    }
                    e.credit = next_credit;
                    (
                        e.write_waker.take(),
                        !e.out.is_empty() && e.credit > 0 && !e.queued,
                    )
                };
                if schedule_now {
                    self.schedule(id, &entry);
                }
                if let Some(w) = waker {
                    w.wake();
                }
            }
            FRAME_DGRAM => {
                let tx = {
                    let e = entry.lock();
                    if !e.is_dgram {
                        return Err("sudoku mux: datagram frame on byte stream");
                    }
                    e.dgram_tx.clone()
                };
                if let Some(tx) = tx {
                    let _ = tx.try_send(p.to_vec());
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    async fn keepalive_loop(self: &Arc<Self>) {
        loop {
            let jitter_ms = OsRng.gen_range(0..TICK_MIN.as_millis() as u64);
            let sleep_dur = TICK_MIN + Duration::from_millis(jitter_ms);
            let closed = self.done_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if self.is_closed() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(sleep_dur) => {}
                _ = closed => return,
            }
            self.check_liveness();
        }
    }

    fn check_liveness(&self) {
        let now = self.now_ns();
        let recv = self.last_recv_ns.load(Ordering::Relaxed);
        let pinged = self.pinged_ns.load(Ordering::Relaxed);
        if pinged > recv && now.saturating_sub(pinged) > PONG_TIMEOUT_NS {
            self.fail("sudoku mux: peer pong timeout");
            return;
        }
        if self.busy.swap(false, Ordering::Relaxed) || now.saturating_sub(recv) > SILENT_PING_NS {
            self.ping_if_answered(now);
        }
        if self.client {
            let end_now = {
                let mut st = self.state.lock();
                st.err.is_none() && self.check_retire_locked(&mut st, now) && st.streams.is_empty()
            };
            if end_now {
                self.begin_graceful_end();
            }
        }
    }
}

fn append_frame(dst: &mut Vec<u8>, typ: u8, id: u32, a: &[u8], b: &[u8]) {
    let total = a.len() + b.len();
    debug_assert!(total <= u16::MAX as usize);
    dst.reserve(HEADER_SIZE + total);
    dst.push(typ);
    dst.extend_from_slice(&id.to_be_bytes());
    dst.extend_from_slice(&(total as u16).to_be_bytes());
    dst.extend_from_slice(a);
    dst.extend_from_slice(b);
}

const STREAM_WRITE_BUF_CAP: usize = 64 * 1024;

pub struct MuxStream {
    sess: Arc<MuxSession>,
    id: u32,
    entry: Arc<Mutex<StreamEntry>>,
}

impl MuxStream {
    fn record_consumed(&self, e: &mut StreamEntry, n: usize) -> usize {
        e.unacked += n;
        if e.unacked < e.window / 4 {
            return 0;
        }
        let mut inc = e.unacked;
        e.unacked = 0;
        let now = self.sess.now_ns();
        let rtt = self.sess.rtt_ns.load(Ordering::Relaxed);
        let elapsed = now.saturating_sub(e.epoch_ns).max(1) as i128;
        if e.window < MAX_WINDOW
            && rtt > 0
            && elapsed * (e.window as i128) < (inc as i128) * 2 * (rtt as i128)
        {
            let next_window = (e.window * 2).min(MAX_WINDOW);
            inc += next_window - e.window;
            e.window = next_window;
        }
        e.epoch_ns = now;
        inc
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut inc_to_send = 0usize;
        let poll = {
            let mut e = self.entry.lock();
            if !e.buf.is_empty() {
                let n = e.buf.len().min(buf.remaining());
                let (a, b) = e.buf.as_slices();
                if a.len() >= n {
                    buf.put_slice(&a[..n]);
                } else {
                    buf.put_slice(a);
                    buf.put_slice(&b[..n - a.len()]);
                }
                e.buf.drain(..n);
                if e.buf.is_empty() && e.buf.capacity() > INITIAL_WINDOW {
                    e.buf = VecDeque::new();
                }
                inc_to_send = self.record_consumed(&mut e, n);
                Poll::Ready(Ok(()))
            } else if e.reset_recv {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "sudoku mux: stream reset by peer",
                )))
            } else if e.fin_recv {
                Poll::Ready(Ok(()))
            } else if self.sess.is_closed() {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku mux: session closed",
                )))
            } else {
                register_waker(&mut e.read_waker, cx.waker());
                Poll::Pending
            }
        };
        if inc_to_send > 0 {
            let bytes = (inc_to_send as u32).to_be_bytes();
            self.sess.control(FRAME_WINDOW, self.id, &bytes, &[]);
        }
        poll
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut need_schedule = false;
        let res = {
            let mut e = self.entry.lock();
            if e.reset_recv {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "sudoku mux: stream reset by peer",
                )));
            }
            if self.sess.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku mux: session closed",
                )));
            }
            if e.fin_sent || e.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku mux: write after shutdown",
                )));
            }
            let room = STREAM_WRITE_BUF_CAP
                .saturating_sub(e.out.len())
                .min(e.credit.saturating_sub(e.out.len()));
            if room == 0 {
                register_waker(&mut e.write_waker, cx.waker());
                if !e.out.is_empty() && e.credit > 0 && !e.queued {
                    need_schedule = true;
                }
                Poll::Pending
            } else {
                let n = buf.len().min(room).min(MAX_PAYLOAD);
                e.out.extend(&buf[..n]);
                if e.credit > 0 && !e.queued {
                    need_schedule = true;
                }
                Poll::Ready(Ok(n))
            }
        };
        if need_schedule {
            self.sess.schedule(self.id, &self.entry);
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut need_schedule = false;
        let res = {
            let mut e = self.entry.lock();
            if e.reset_recv {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "sudoku mux: stream reset by peer",
                )));
            }
            if self.sess.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku mux: session closed",
                )));
            }
            if e.out.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                register_waker(&mut e.write_waker, cx.waker());
                if e.credit > 0 && !e.queued {
                    need_schedule = true;
                }
                Poll::Pending
            }
        };
        if need_schedule {
            self.sess.schedule(self.id, &self.entry);
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let (send_fin, remove) = {
            let mut e = self.entry.lock();
            if e.fin_sent || e.reset_recv {
                (false, false)
            } else {
                e.fin_sent = true;
                (true, e.fin_recv)
            }
        };
        if send_fin {
            self.sess.control(FRAME_FIN, self.id, &[], &[]);
            if remove {
                self.sess.remove_stream(self.id);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let mut need_schedule = false;
        let (send_reset, send_fin, remove_now) = {
            let mut e = self.entry.lock();
            if e.closed {
                return;
            }
            e.closed = true;
            e.buf.clear();
            e.dgram_tx = None;
            if e.reset_recv {
                e.out.clear();
                (false, false, false)
            } else if !e.fin_recv {
                e.out.clear();
                (true, false, true)
            } else if e.fin_sent {
                (false, false, false)
            } else if e.out.is_empty() {
                e.fin_sent = true;
                (false, true, true)
            } else {
                e.fin_sent = true;
                e.fin_deferred = true;
                if e.credit > 0 && !e.queued {
                    need_schedule = true;
                }
                (false, false, false)
            }
        };
        if !self.sess.is_closed() {
            if need_schedule {
                self.sess.schedule(self.id, &self.entry);
            }
            if send_reset {
                self.sess.control(FRAME_RESET, self.id, &[], &[]);
            } else if send_fin {
                self.sess.control(FRAME_FIN, self.id, &[], &[]);
            }
            if remove_now {
                self.sess.remove_stream(self.id);
            }
        }
    }
}

fn register_waker(slot: &mut Option<Waker>, new_waker: &Waker) {
    if slot.as_ref().is_none_or(|w| !w.will_wake(new_waker)) {
        *slot = Some(new_waker.clone());
    }
}

struct MuxDgramDropGuard {
    sess: Arc<MuxSession>,
    id: u32,
    entry: Arc<Mutex<StreamEntry>>,
}

impl Drop for MuxDgramDropGuard {
    fn drop(&mut self) {
        let send_reset = {
            let mut e = self.entry.lock();
            if e.closed {
                false
            } else {
                e.closed = true;
                e.dgram_tx = None;
                !e.reset_recv && !e.fin_recv
            }
        };
        if !self.sess.is_closed() {
            if send_reset {
                self.sess.control(FRAME_RESET, self.id, &[], &[]);
            }
            self.sess.remove_stream(self.id);
        }
    }
}

pub struct MuxDatagramSendHalf {
    sess: Arc<MuxSession>,
    id: u32,
    target_wire: Vec<u8>,
    _guard: Arc<MuxDgramDropGuard>,
}

pub struct MuxDatagramRecvHalf {
    rx: mpsc::Receiver<Vec<u8>>,
    target_addr: Option<SocketAddr>,
    last_peer: Option<SocketAddr>,
    _guard: Arc<MuxDgramDropGuard>,
}

pub struct MuxDatagrams {
    send_half: Option<MuxDatagramSendHalf>,
    recv_half: Option<MuxDatagramRecvHalf>,
}

impl MuxDatagrams {
    fn new(
        sess: Arc<MuxSession>,
        id: u32,
        entry: Arc<Mutex<StreamEntry>>,
        rx: mpsc::Receiver<Vec<u8>>,
        target: Target,
    ) -> Self {
        let mut target_wire = Vec::with_capacity(32);
        AddressFormat::SOCKS
            .put(&mut target_wire, &target)
            .unwrap_or_default();
        let target_addr = target.addr();
        let guard = Arc::new(MuxDgramDropGuard {
            sess: Arc::clone(&sess),
            id,
            entry,
        });
        Self {
            send_half: Some(MuxDatagramSendHalf {
                sess,
                id,
                target_wire,
                _guard: Arc::clone(&guard),
            }),
            recv_half: Some(MuxDatagramRecvHalf {
                rx,
                target_addr,
                last_peer: None,
                _guard: guard,
            }),
        }
    }
}

#[async_trait]
impl DatagramSend for MuxDatagramSendHalf {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        if self.target_wire.len() + packet.len() > MAX_PAYLOAD {
            return Ok(());
        }
        let mut msg = Vec::with_capacity(self.target_wire.len() + packet.len());
        msg.extend_from_slice(&self.target_wire);
        msg.extend_from_slice(&packet);
        self.sess.queue_datagram(self.id, &msg)
    }
}

#[async_trait]
impl DatagramRecv for MuxDatagramRecvHalf {
    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let Some(frame) = self.rx.recv().await else {
                bail!("sudoku mux: datagram stream closed");
            };
            let Ok(Some((src_target, payload))) = AddressFormat::SOCKS.split(&frame) else {
                continue;
            };
            self.last_peer = match (self.target_addr, src_target.addr()) {
                (Some(orig), Some(sender)) if same_reply_family(orig, sender) => Some(sender),
                _ => None,
            };
            return Ok(payload.to_vec());
        }
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.last_peer
    }
}

#[async_trait]
impl Datagram for MuxDatagrams {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.send_half
            .as_mut()
            .expect("MuxDatagrams not split")
            .send(packet)
            .await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.recv_half
            .as_mut()
            .expect("MuxDatagrams not split")
            .recv()
            .await
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.recv_half.as_ref().and_then(DatagramRecv::reply_peer)
    }

    fn try_split(&mut self) -> Option<(Box<dyn DatagramSend>, Box<dyn DatagramRecv>)> {
        let send = self.send_half.take()?;
        let recv = self.recv_half.take()?;
        Some((Box::new(send), Box::new(recv)))
    }
}

pub struct ServerMuxDatagrams {
    sess: Arc<MuxSession>,
    id: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    _guard: MuxDgramDropGuard,
}

impl ServerMuxDatagrams {
    fn new(
        sess: &Arc<MuxSession>,
        id: u32,
        entry: Arc<Mutex<StreamEntry>>,
        rx: mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        let guard = MuxDgramDropGuard {
            sess: Arc::clone(sess),
            id,
            entry,
        };
        Self {
            sess: Arc::clone(sess),
            id,
            rx,
            _guard: guard,
        }
    }

    pub async fn recv_addressed(&mut self) -> Option<(Target, Vec<u8>)> {
        loop {
            let frame = self.rx.recv().await?;
            if let Ok(Some((target, payload))) = AddressFormat::SOCKS.split(&frame) {
                return Some((target, payload.to_vec()));
            }
        }
    }

    pub fn send_addressed(&self, target: &Target, payload: &[u8]) -> Result<()> {
        let mut msg = Vec::with_capacity(32 + payload.len());
        AddressFormat::SOCKS.put(&mut msg, target)?;
        if msg.len() + payload.len() > MAX_PAYLOAD {
            return Ok(());
        }
        msg.extend_from_slice(payload);
        self.sess.queue_datagram(self.id, &msg)
    }
}

#[doc(hidden)]
pub(crate) fn fuzz_frames(data: &[u8]) {
    let origin = Instant::now();
    let now_ns = MuxSession::INITIAL_OFFSET_NS;
    let (accept_tx, _accept_rx) = mpsc::channel(ACCEPT_BACKLOG);
    let sess = Arc::new(MuxSession {
        origin,
        client: false,
        state: Mutex::new(SessionState {
            streams: HashMap::new(),
            ready_queue: VecDeque::new(),
            urgent: Vec::with_capacity(256),
            next_id: 2,
            err: None,
            retired: false,
            empty_since_ns: now_ns,
        }),
        writer_wake: Notify::new(),
        done_notify: Notify::new(),
        closed_flag: AtomicBool::new(false),
        rtt_ns: AtomicI64::new(0),
        last_recv_ns: AtomicI64::new(now_ns),
        pinged_ns: AtomicI64::new(0),
        busy: AtomicBool::new(false),
        closing_ping_ns: AtomicI64::new(0),
        opened_total: AtomicU64::new(0),
    });

    let accept_tx = Some(accept_tx);
    let mut rest = data;
    for _ in 0..64 {
        if rest.len() < HEADER_SIZE {
            break;
        }
        let typ = rest[0];
        let id = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
        let len = u16::from_be_bytes([rest[5], rest[6]]) as usize;
        if len > MAX_PAYLOAD || rest.len() < HEADER_SIZE + len {
            break;
        }
        let payload = &rest[HEADER_SIZE..HEADER_SIZE + len];

        let mut re = Vec::with_capacity(HEADER_SIZE + len);
        append_frame(&mut re, typ, id, payload, &[]);
        assert_eq!(re.as_slice(), &rest[..HEADER_SIZE + len]);

        if sess
            .handle_frame(typ, id, payload, now_ns, &accept_tx)
            .is_err()
        {
            break;
        }
        rest = &rest[HEADER_SIZE + len..];
    }
}
