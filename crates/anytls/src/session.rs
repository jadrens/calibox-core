use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use bytes::Bytes;
use calibox_transport::{AddressFormat, Flow, Handler, Origin, Stream, Target};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::AbortHandle;
use tracing::{debug, warn};

use crate::frame::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, HEADER_LEN,
    PROTOCOL_VERSION, encode_frame, format_settings, parse_settings, read_frame, sha256_password,
};
use crate::padding::{CHECK_MARK, PaddingFactory, SharedPadding};
use crate::uot::{is_uot_target, serve_uot_stream};

const STREAM_CHANNEL_CAPACITY: usize = 512;
const SYNACK_PROBE_DELAY: Duration = Duration::from_secs(3);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);
const STREAM_SYNACK_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Debug)]
enum StreamEvent {
    Data(Bytes),
    Eof,
    Error(String),
}

struct StreamState {
    tx: mpsc::Sender<StreamEvent>,
}

struct SessionWriter {
    writer: tokio::io::WriteHalf<Stream>,
    shared_padding: SharedPadding,
    pkt_index: u32,
    send_padding: bool,
    buffering: bool,
    buffer: Vec<u8>,
    is_client: bool,
}

impl SessionWriter {
    async fn write_raw(&mut self, buf: &[u8]) -> io::Result<()> {
        self.writer.write_all(buf).await?;
        self.writer.flush().await
    }

    /// Exact `sing-anytls` `Session.writeConn` buffering + padding record shaping.
    async fn write_conn(&mut self, data: &[u8]) -> io::Result<()> {
        if !self.is_client {
            return self.write_raw(data).await;
        }
        if self.buffering {
            self.buffer.extend_from_slice(data);
            return Ok(());
        }

        let mut owned;
        let mut slice: &[u8] = if !self.buffer.is_empty() {
            owned = std::mem::take(&mut self.buffer);
            owned.extend_from_slice(data);
            &owned
        } else {
            data
        };

        if self.send_padding {
            let pkt = self.pkt_index;
            self.pkt_index = pkt.saturating_add(1);
            let padding = self.shared_padding.current();
            if pkt < padding.stop() {
                let pkt_sizes = padding.generate_record_payload_sizes(pkt);
                for l in pkt_sizes {
                    let remain = slice.len();
                    if l == CHECK_MARK {
                        if remain == 0 {
                            break;
                        }
                        continue;
                    }
                    let target = l.max(0) as usize;
                    if target == 0 {
                        continue;
                    }
                    if remain > target {
                        self.writer.write_all(&slice[..target]).await?;
                        slice = &slice[target..];
                    } else if remain > 0 {
                        let pad_len = target.saturating_sub(remain + HEADER_LEN);
                        if pad_len > 0 {
                            let mut combined = Vec::with_capacity(remain + HEADER_LEN + pad_len);
                            combined.extend_from_slice(slice);
                            Self::append_waste_frame(&mut combined, pad_len);
                            self.writer.write_all(&combined).await?;
                        } else {
                            self.writer.write_all(slice).await?;
                        }
                        slice = &[];
                    } else {
                        let mut waste = Vec::with_capacity(HEADER_LEN + target);
                        Self::append_waste_frame(&mut waste, target);
                        self.writer.write_all(&waste).await?;
                    }
                }
                if !slice.is_empty() {
                    self.writer.write_all(slice).await?;
                }
                return self.writer.flush().await;
            } else {
                self.send_padding = false;
            }
        }

        self.write_raw(slice).await
    }

    fn append_waste_frame(buf: &mut Vec<u8>, pad_len: usize) {
        let capped = pad_len.min(u16::MAX as usize);
        let start = buf.len();
        buf.resize(start + HEADER_LEN + capped, 0);
        buf[start] = CMD_WASTE;
        buf[start + 1..start + 5].copy_from_slice(&0u32.to_be_bytes());
        buf[start + 5..start + 7].copy_from_slice(&(capped as u16).to_be_bytes());
    }

    async fn send_frame(&mut self, cmd: u8, stream_id: u32, data: &[u8]) -> io::Result<()> {
        let mut buf = Vec::with_capacity(HEADER_LEN + data.len());
        encode_frame(&mut buf, cmd, stream_id, data);
        self.write_conn(&buf).await
    }
}

/// A multiplexed AnyTLS session (client or server side).
pub struct Session {
    seq: u64,
    closed: AtomicBool,
    peer_version: AtomicU8,
    next_stream_id: AtomicU32,
    idle_since: Mutex<Option<Instant>>,
    streams: Mutex<HashMap<u32, StreamState>>,
    syn_watchers: Mutex<HashMap<u32, AbortHandle>>,
    heartbeat_tx: tokio::sync::watch::Sender<u64>,
    writer: Arc<AsyncMutex<SessionWriter>>,
    shared_padding: SharedPadding,
}

impl Session {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn active_streams(&self) -> usize {
        self.streams.lock().len()
    }

    pub fn idle_since(&self) -> Option<Instant> {
        *self.idle_since.lock()
    }

    pub fn touch_idle(&self) {
        *self.idle_since.lock() = Some(Instant::now());
    }

    fn clear_idle(&self) {
        *self.idle_since.lock() = None;
    }

    pub fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Acquire)
    }

    fn cancel_syn_watcher(&self, stream_id: u32) {
        if let Some(handle) = self.syn_watchers.lock().remove(&stream_id) {
            handle.abort();
        }
    }

    fn has_pending_syn(&self, stream_id: u32) -> bool {
        self.syn_watchers.lock().contains_key(&stream_id)
    }

    async fn fail_pending_syn_stream(&self, stream_id: u32) {
        if self.syn_watchers.lock().remove(&stream_id).is_none() {
            return;
        }
        let removed = self.streams.lock().remove(&stream_id);
        if let Some(st) = removed {
            let _ = st
                .tx
                .send(StreamEvent::Error("anytls stream synack timeout".into()))
                .await;
        }
        let mut w = self.writer.lock().await;
        let _ = w.send_frame(CMD_FIN, stream_id, &[]).await;
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let pending_syns: HashMap<u32, AbortHandle> =
            std::mem::take(&mut *self.syn_watchers.lock());
        for handle in pending_syns.values() {
            handle.abort();
        }
        let drained: Vec<_> = self.streams.lock().drain().collect();
        for (sid, st) in drained {
            let ev = if pending_syns.contains_key(&sid) {
                StreamEvent::Error("anytls session closed before synack".into())
            } else {
                StreamEvent::Eof
            };
            let _ = st.tx.try_send(ev);
        }
        let mut w = self.writer.lock().await;
        let _ = w.writer.shutdown().await;
    }

    /// Create a client-side session:
    /// - Record 0 (`pkt = 0`): `[SHA256(password) (32B) || u16_be(pad0_len) || 0x00 * pad0_len]`
    /// - Buffers `cmdSettings` (`buffering = true`) so `[cmdSettings + cmdSYN(1) + cmdPSH(1, addr)]`
    ///   flushes together as `pkt = 1` (exact `sing-anytls` wire behavior).
    pub async fn new_client(
        seq: u64,
        io: Stream,
        password: &str,
        client_metadata: &str,
        shared_padding: SharedPadding,
    ) -> Result<Arc<Self>> {
        let padding = shared_padding.current();
        let (mut reader, mut writer) = tokio::io::split(io);

        let hash = sha256_password(password);
        let pad0_len = padding.generate_padding0_len().min(u16::MAX as usize);
        let mut auth_packet = Vec::with_capacity(32 + 2 + pad0_len);
        auth_packet.extend_from_slice(&hash);
        auth_packet.extend_from_slice(&(pad0_len as u16).to_be_bytes());
        if pad0_len > 0 {
            auth_packet.resize(32 + 2 + pad0_len, 0);
        }
        writer.write_all(&auth_packet).await?;
        writer.flush().await?;

        let settings_payload = format_settings(&[
            ("v", &PROTOCOL_VERSION.to_string()),
            ("client", client_metadata),
            ("padding-md5", padding.md5_hex()),
        ]);
        let mut buffered_settings = Vec::with_capacity(HEADER_LEN + settings_payload.len());
        encode_frame(&mut buffered_settings, CMD_SETTINGS, 0, &settings_payload);

        let (heartbeat_tx, _) = tokio::sync::watch::channel(0u64);
        let session = Arc::new(Self {
            seq,
            closed: AtomicBool::new(false),
            peer_version: AtomicU8::new(0),
            next_stream_id: AtomicU32::new(1),
            idle_since: Mutex::new(Some(Instant::now())),
            streams: Mutex::new(HashMap::new()),
            syn_watchers: Mutex::new(HashMap::new()),
            heartbeat_tx,
            writer: Arc::new(AsyncMutex::new(SessionWriter {
                writer,
                shared_padding: shared_padding.clone(),
                pkt_index: 1,
                send_padding: true,
                buffering: true,
                buffer: buffered_settings,
                is_client: true,
            })),
            shared_padding,
        });

        let sess = Arc::clone(&session);
        tokio::spawn(async move {
            sess.client_read_loop(&mut reader).await;
            sess.close().await;
        });

        Ok(session)
    }

    async fn client_read_loop(self: &Arc<Self>, reader: &mut tokio::io::ReadHalf<Stream>) {
        loop {
            let frame = match read_frame(reader).await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    debug!("anytls client session {} read error: {e}", self.seq);
                    break;
                }
            };
            match frame.cmd {
                CMD_WASTE => {}
                CMD_PSH => {
                    if frame.data.is_empty() {
                        continue;
                    }
                    self.cancel_syn_watcher(frame.stream_id);
                    let tx = self
                        .streams
                        .lock()
                        .get(&frame.stream_id)
                        .map(|s| s.tx.clone());
                    if let Some(tx) = tx
                        && tx
                            .send(StreamEvent::Data(Bytes::from(frame.data)))
                            .await
                            .is_err()
                    {
                        self.streams.lock().remove(&frame.stream_id);
                    }
                }
                CMD_FIN => {
                    self.cancel_syn_watcher(frame.stream_id);
                    let st = self.streams.lock().remove(&frame.stream_id);
                    if let Some(st) = st {
                        let _ = st.tx.send(StreamEvent::Eof).await;
                    }
                }
                CMD_SYNACK => {
                    self.cancel_syn_watcher(frame.stream_id);
                    if !frame.data.is_empty() {
                        let msg = format!("remote: {}", String::from_utf8_lossy(&frame.data));
                        let st = self.streams.lock().remove(&frame.stream_id);
                        if let Some(st) = st {
                            let _ = st.tx.send(StreamEvent::Error(msg)).await;
                        }
                    }
                }
                CMD_HEART_REQUEST => {
                    let sid = frame.stream_id;
                    let sess = Arc::clone(self);
                    tokio::spawn(async move {
                        let res = {
                            let mut w = sess.writer.lock().await;
                            w.send_frame(CMD_HEART_RESPONSE, sid, &[]).await
                        };
                        if res.is_err() {
                            sess.close().await;
                        }
                    });
                }
                CMD_HEART_RESPONSE => {
                    self.heartbeat_tx.send_modify(|n| *n = n.wrapping_add(1));
                }
                CMD_SERVER_SETTINGS => {
                    let settings = parse_settings(&frame.data);
                    if let Some(v) = settings.get("v").and_then(|s| s.parse::<u8>().ok()) {
                        self.peer_version.store(v, Ordering::Release);
                    }
                }
                CMD_UPDATE_PADDING_SCHEME => {
                    if !frame.data.is_empty()
                        && let Err(e) = self.shared_padding.update_raw(&frame.data)
                    {
                        warn!("anytls server sent invalid padding scheme: {e}");
                        break;
                    }
                }
                CMD_ALERT => {
                    let msg = String::from_utf8_lossy(&frame.data);
                    warn!("anytls server alert: {msg}");
                    break;
                }
                other => {
                    debug!("anytls client ignoring unknown cmd {other}");
                }
            }
        }
    }

    pub async fn send_heartbeat(&self, stream_id: u32) -> io::Result<()> {
        let res = {
            let mut w = self.writer.lock().await;
            w.send_frame(CMD_HEART_REQUEST, stream_id, &[]).await
        };
        if res.is_err() {
            self.close().await;
        }
        res
    }

    /// Open a logical client stream to `target` without adding a 1-RTT block.
    /// Matches `sing-anytls` `Session.OpenStream` + `CreateProxy` (`WriteAddrPort`).
    pub async fn open_stream(
        self: &Arc<Self>,
        target: &Target,
        pool: Option<Weak<SessionClient>>,
    ) -> Result<Stream> {
        self.open_stream_with_policy(target, pool, false).await
    }

    async fn open_stream_with_policy(
        self: &Arc<Self>,
        target: &Target,
        pool: Option<Weak<SessionClient>>,
        close_session_on_drop: bool,
    ) -> Result<Stream> {
        if self.is_closed() {
            bail!("anytls session closed");
        }
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

        let mut addr_buf = Vec::with_capacity(32);
        AddressFormat::SOCKS.put(&mut addr_buf, target)?;

        self.clear_idle();
        self.streams.lock().insert(stream_id, StreamState { tx });

        let sess = Arc::clone(self);
        let mut hb_rx = self.heartbeat_tx.subscribe();
        let task = tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            loop {
                tokio::time::sleep(SYNACK_PROBE_DELAY).await;
                if sess.is_closed() || !sess.has_pending_syn(stream_id) {
                    return;
                }
                if sess.peer_version() < 2 {
                    sess.syn_watchers.lock().remove(&stream_id);
                    return;
                }
                if started.elapsed() >= STREAM_SYNACK_TIMEOUT {
                    sess.fail_pending_syn_stream(stream_id).await;
                    return;
                }
                let before = *hb_rx.borrow_and_update();
                if sess.send_heartbeat(stream_id).await.is_err() {
                    return;
                }
                let alive = tokio::time::timeout(HEARTBEAT_TIMEOUT, async {
                    loop {
                        if hb_rx.changed().await.is_err() {
                            return false;
                        }
                        if *hb_rx.borrow_and_update() != before {
                            return true;
                        }
                    }
                })
                .await
                .unwrap_or(false);
                if !alive {
                    sess.close().await;
                    return;
                }
                if !sess.has_pending_syn(stream_id) {
                    return;
                }
                if started.elapsed() >= STREAM_SYNACK_TIMEOUT {
                    sess.fail_pending_syn_stream(stream_id).await;
                    return;
                }
            }
        });
        if let Some(prev) = self
            .syn_watchers
            .lock()
            .insert(stream_id, task.abort_handle())
        {
            prev.abort();
        }

        let open_res: io::Result<()> = {
            let mut w = self.writer.lock().await;
            // Write `cmdSYN` (buffered if `stream_id == 1`), clear `buffering`, and flush with `cmdPSH(addr)`!
            match w.send_frame(CMD_SYN, stream_id, &[]).await {
                Ok(()) => {
                    w.buffering = false;
                    w.send_frame(CMD_PSH, stream_id, &addr_buf).await
                }
                Err(e) => Err(e),
            }
        };
        if let Err(e) = open_res {
            self.cancel_syn_watcher(stream_id);
            self.streams.lock().remove(&stream_id);
            self.close().await;
            return Err(e.into());
        }

        if self.is_closed() {
            self.cancel_syn_watcher(stream_id);
            self.streams.lock().remove(&stream_id);
            bail!("anytls session closed during stream open");
        }

        Ok(Box::new(
            AnyTlsStream::new(Arc::clone(self), stream_id, rx, pool)
                .with_close_session_on_drop(close_session_on_drop),
        ))
    }

    /// Run a server-side AnyTLS session after authentication has succeeded and `padding0` was discarded.
    pub async fn run_server(
        io: Stream,
        inbound_name: String,
        peer_addr: std::net::SocketAddr,
        user_index: usize,
        allow_udp: bool,
        padding: Arc<PaddingFactory>,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let (mut reader, writer) = tokio::io::split(io);
        let shared_padding = SharedPadding::new((*padding).clone());
        let (heartbeat_tx, _) = tokio::sync::watch::channel(0u64);
        let session = Arc::new(Self {
            seq: 0,
            closed: AtomicBool::new(false),
            peer_version: AtomicU8::new(1),
            next_stream_id: AtomicU32::new(1),
            idle_since: Mutex::new(None),
            streams: Mutex::new(HashMap::new()),
            syn_watchers: Mutex::new(HashMap::new()),
            heartbeat_tx,
            writer: Arc::new(AsyncMutex::new(SessionWriter {
                writer,
                shared_padding: shared_padding.clone(),
                pkt_index: 0,
                send_padding: false,
                buffering: false,
                buffer: Vec::new(),
                is_client: false,
            })),
            shared_padding,
        });

        let mut received_settings = false;

        loop {
            let frame = match read_frame(&mut reader).await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    debug!("anytls server session read error from {peer_addr}: {e}");
                    break;
                }
            };
            match frame.cmd {
                CMD_WASTE => {}
                CMD_SETTINGS => {
                    received_settings = true;
                    let settings = parse_settings(&frame.data);
                    let client_v = settings
                        .get("v")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(1);
                    session.peer_version.store(client_v, Ordering::Release);

                    let mut reply = Vec::new();
                    let client_md5 = settings
                        .get("padding-md5")
                        .map(String::as_str)
                        .unwrap_or("");
                    if !client_md5.eq_ignore_ascii_case(padding.md5_hex()) {
                        encode_frame(
                            &mut reply,
                            CMD_UPDATE_PADDING_SCHEME,
                            0,
                            padding.raw_scheme(),
                        );
                    }
                    if client_v >= 2 {
                        let server_settings =
                            format_settings(&[("v", &PROTOCOL_VERSION.to_string())]);
                        encode_frame(&mut reply, CMD_SERVER_SETTINGS, 0, &server_settings);
                    }
                    if !reply.is_empty() {
                        let mut w = session.writer.lock().await;
                        if w.write_raw(&reply).await.is_err() {
                            break;
                        }
                    }
                }
                CMD_HEART_REQUEST => {
                    let sid = frame.stream_id;
                    let sess = Arc::clone(&session);
                    tokio::spawn(async move {
                        let mut w = sess.writer.lock().await;
                        let _ = w.send_frame(CMD_HEART_RESPONSE, sid, &[]).await;
                    });
                }
                CMD_HEART_RESPONSE => {}
                CMD_SYN => {
                    if !received_settings {
                        let mut w = session.writer.lock().await;
                        let _ = w
                            .send_frame(CMD_ALERT, 0, b"client did not send its settings")
                            .await;
                        break;
                    }
                    let sid = frame.stream_id;
                    if session.streams.lock().contains_key(&sid) {
                        continue;
                    }
                    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                    session.streams.lock().insert(sid, StreamState { tx });

                    let sess = Arc::clone(&session);
                    let handler = Arc::clone(&handler);
                    let inbound_name = inbound_name.clone();
                    tokio::spawn(async move {
                        let mut logical = AnyTlsStream::new(Arc::clone(&sess), sid, rx, None);
                        let target = match AddressFormat::SOCKS.read(&mut logical).await {
                            Ok(t) => t,
                            Err(e) => {
                                let mut w = sess.writer.lock().await;
                                if sess.peer_version() >= 2 {
                                    let msg = e.to_string();
                                    let _ = w.send_frame(CMD_SYNACK, sid, msg.as_bytes()).await;
                                }
                                let _ = w.send_frame(CMD_FIN, sid, &[]).await;
                                sess.streams.lock().remove(&sid);
                                return;
                            }
                        };

                        let origin = Origin::new(&inbound_name, peer_addr).user(Some(user_index));
                        if let Some(uot_ver) = is_uot_target(&target) {
                            if !allow_udp {
                                let mut w = sess.writer.lock().await;
                                if sess.peer_version() >= 2 {
                                    let _ = w.send_frame(CMD_SYNACK, sid, b"UDP disabled").await;
                                }
                                let _ = w.send_frame(CMD_FIN, sid, &[]).await;
                                sess.streams.lock().remove(&sid);
                                return;
                            }
                            if sess.peer_version() >= 2 {
                                let mut w = sess.writer.lock().await;
                                let _ = w.send_frame(CMD_SYNACK, sid, &[]).await;
                            }
                            logical.disarm_drop_fin();
                            let _ =
                                serve_uot_stream(Box::new(logical), origin, uot_ver, handler).await;
                            let mut w = sess.writer.lock().await;
                            let _ = w.send_frame(CMD_FIN, sid, &[]).await;
                            sess.streams.lock().remove(&sid);
                            return;
                        }

                        match handler.connect(Flow::new(target, origin)).await {
                            Ok(mut upstream) => {
                                if sess.peer_version() >= 2 {
                                    let mut w = sess.writer.lock().await;
                                    if w.send_frame(CMD_SYNACK, sid, &[]).await.is_err() {
                                        sess.streams.lock().remove(&sid);
                                        return;
                                    }
                                }
                                logical.disarm_drop_fin();
                                let _ = tokio::io::copy_bidirectional(&mut logical, &mut upstream)
                                    .await;
                                let _ = upstream.shutdown().await;
                                let mut w = sess.writer.lock().await;
                                let _ = w.send_frame(CMD_FIN, sid, &[]).await;
                            }
                            Err(e) => {
                                logical.disarm_drop_fin();
                                let mut w = sess.writer.lock().await;
                                if sess.peer_version() >= 2 {
                                    let msg = e.to_string();
                                    let _ = w.send_frame(CMD_SYNACK, sid, msg.as_bytes()).await;
                                }
                                let _ = w.send_frame(CMD_FIN, sid, &[]).await;
                            }
                        }
                        sess.streams.lock().remove(&sid);
                    });
                }
                CMD_PSH => {
                    if frame.data.is_empty() {
                        continue;
                    }
                    let tx = session
                        .streams
                        .lock()
                        .get(&frame.stream_id)
                        .map(|s| s.tx.clone());
                    if let Some(tx) = tx
                        && tx
                            .send(StreamEvent::Data(Bytes::from(frame.data)))
                            .await
                            .is_err()
                    {
                        session.streams.lock().remove(&frame.stream_id);
                    }
                }
                CMD_FIN => {
                    let st = session.streams.lock().remove(&frame.stream_id);
                    if let Some(st) = st {
                        let _ = st.tx.send(StreamEvent::Eof).await;
                    }
                }
                CMD_ALERT => {
                    break;
                }
                other => {
                    debug!("anytls server ignoring unknown cmd {other}");
                }
            }
        }

        session.close().await;
        Ok(())
    }
}

/// Logical AnyTLS stream implementing `AsyncRead + AsyncWrite + Io`.
pub struct AnyTlsStream {
    session: Arc<Session>,
    stream_id: u32,
    rx: mpsc::Receiver<StreamEvent>,
    read_buf: Bytes,
    read_eof: bool,
    fin_sent: bool,
    close_session_on_drop: bool,
    pool: Option<Weak<SessionClient>>,
    write_fut: Option<Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>>>,
}

impl AnyTlsStream {
    fn new(
        session: Arc<Session>,
        stream_id: u32,
        rx: mpsc::Receiver<StreamEvent>,
        pool: Option<Weak<SessionClient>>,
    ) -> Self {
        Self {
            session,
            stream_id,
            rx,
            read_buf: Bytes::new(),
            read_eof: false,
            fin_sent: false,
            close_session_on_drop: false,
            pool,
            write_fut: None,
        }
    }

    fn with_close_session_on_drop(mut self, close: bool) -> Self {
        self.close_session_on_drop = close;
        self
    }

    fn disarm_drop_fin(&mut self) {
        self.fin_sent = true;
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        let sess = Arc::clone(&self.session);
        let sid = self.stream_id;
        sess.cancel_syn_watcher(sid);
        sess.streams.lock().remove(&sid);
        let close_sess = self.close_session_on_drop;
        let send_fin = !self.fin_sent;
        let pool = if close_sess { None } else { self.pool.take() };

        if (send_fin || close_sess) && !sess.is_closed() {
            // Acquire `try_lock_owned` synchronously when uncontended so `CMD_FIN` is strictly
            // serialized ahead of any subsequent stream popping this session from `idle_pool`.
            let try_guard = Arc::clone(&sess.writer).try_lock_owned().ok();
            let sess_fin = Arc::clone(&sess);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let mut write_failed = false;
                    if send_fin {
                        let mut w = match try_guard {
                            Some(g) => g,
                            None => Arc::clone(&sess_fin.writer).lock_owned().await,
                        };
                        if w.send_frame(CMD_FIN, sid, &[]).await.is_err() {
                            write_failed = true;
                        }
                    } else {
                        drop(try_guard);
                    }
                    if close_sess || write_failed {
                        sess_fin.close().await;
                    }
                });
            }
        }
        if let Some(weak) = pool
            && let Some(client) = weak.upgrade()
        {
            client.return_idle(sess);
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(StreamEvent::Data(data))) => {
                let n = buf.remaining().min(data.len());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf = data.slice(n..);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(StreamEvent::Eof)) | Poll::Ready(None) => {
                self.read_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(StreamEvent::Error(msg))) => {
                self.read_eof = true;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, msg)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(mut fut) = self.write_fut.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.write_fut = Some(fut);
                    return Poll::Pending;
                }
            }
        }
        if self.session.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            )));
        }
        let data = buf.to_vec();
        let written = data.len();
        let sess = Arc::clone(&self.session);
        let sid = self.stream_id;
        let mut fut: Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>> =
            Box::pin(async move {
                let res = {
                    let mut w = sess.writer.lock().await;
                    w.send_frame(CMD_PSH, sid, &data).await
                };
                if res.is_err() {
                    sess.close().await;
                }
                res
            });
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                self.write_fut = Some(fut);
                Poll::Ready(Ok(written))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(mut fut) = self.write_fut.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(res) => return Poll::Ready(res),
                Poll::Pending => {
                    self.write_fut = Some(fut);
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(mut fut) = self.write_fut.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.write_fut = Some(fut);
                    return Poll::Pending;
                }
            }
        }
        if self.fin_sent {
            return Poll::Ready(Ok(()));
        }
        self.fin_sent = true;
        let sess = Arc::clone(&self.session);
        let sid = self.stream_id;
        let mut fut: Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>> =
            Box::pin(async move {
                let res = {
                    let mut w = sess.writer.lock().await;
                    w.send_frame(CMD_FIN, sid, &[]).await
                };
                if res.is_err() {
                    sess.close().await;
                }
                res
            });
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                self.write_fut = Some(fut);
                Poll::Pending
            }
        }
    }
}

type DialFn = Arc<
    dyn Fn() -> Pin<Box<dyn std::future::Future<Output = Result<Stream>> + Send>> + Send + Sync,
>;

/// Multiplexed session pool matching `sing-anytls/session/client.go`.
pub struct SessionClient {
    password: String,
    client_metadata: String,
    shared_padding: SharedPadding,
    idle_check_interval: Duration,
    idle_timeout: Duration,
    min_idle_session: usize,
    disable_reuse: AtomicBool,
    ticker_started: AtomicBool,
    next_seq: AtomicU64,
    closed: AtomicBool,
    idle_pool: Mutex<BTreeMap<u64, Arc<Session>>>,
    all_sessions: Mutex<Vec<Arc<Session>>>,
    dial_fn: DialFn,
}

impl SessionClient {
    pub fn new(
        password: String,
        client_metadata: String,
        idle_check_interval: Duration,
        idle_timeout: Duration,
        min_idle_session: usize,
        dial_fn: DialFn,
    ) -> Arc<Self> {
        let client = Arc::new(Self {
            password,
            client_metadata,
            shared_padding: SharedPadding::default(),
            idle_check_interval,
            idle_timeout,
            min_idle_session,
            disable_reuse: AtomicBool::new(false),
            ticker_started: AtomicBool::new(false),
            next_seq: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            idle_pool: Mutex::new(BTreeMap::new()),
            all_sessions: Mutex::new(Vec::new()),
            dial_fn,
        });

        client.ensure_ticker_started();
        client
    }

    pub fn set_disable_reuse(&self, disable: bool) {
        self.disable_reuse.store(disable, Ordering::Release);
    }

    fn ensure_ticker_started(self: &Arc<Self>) {
        if self.disable_reuse.load(Ordering::Acquire) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .ticker_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(self);
        let interval = self.idle_check_interval.max(Duration::from_millis(50));
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(this) = weak.upgrade() else {
                    break;
                };
                if this.closed.load(Ordering::Acquire) {
                    break;
                }
                this.idle_cleanup().await;
            }
        });
    }

    pub fn shared_padding(&self) -> &SharedPadding {
        &self.shared_padding
    }

    pub fn idle_check_interval(&self) -> Duration {
        self.idle_check_interval
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn idle_count(&self) -> usize {
        self.idle_pool.lock().len()
    }

    pub fn active_session_count(&self) -> usize {
        let mut all = self.all_sessions.lock();
        all.retain(|s| !s.is_closed());
        all.len()
    }

    fn return_idle(&self, session: Arc<Session>) {
        if self.closed.load(Ordering::Acquire) || session.is_closed() {
            return;
        }
        session.touch_idle();
        self.idle_pool.lock().insert(session.seq(), session);
    }

    pub async fn create_stream(self: &Arc<Self>, target: &Target) -> Result<Stream> {
        if self.closed.load(Ordering::Acquire) {
            bail!("anytls client closed");
        }
        if self.disable_reuse.load(Ordering::Acquire) {
            let fresh = self.create_session().await?;
            let res = fresh.open_stream_with_policy(target, None, true).await;
            if res.is_err() {
                fresh.close().await;
            }
            return res;
        }
        self.ensure_ticker_started();
        if let Some(idle_sess) = self.pop_idle_session() {
            match idle_sess
                .open_stream(target, Some(Arc::downgrade(self)))
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(_) => {
                    idle_sess.close().await;
                }
            }
        }
        let fresh = self.create_session().await?;
        let res = fresh.open_stream(target, Some(Arc::downgrade(self))).await;
        if res.is_err() {
            fresh.close().await;
        } else if self.min_idle_session > 0 {
            let this = Arc::clone(self);
            tokio::spawn(async move {
                this.ensure_min_idle().await;
            });
        }
        res
    }

    fn pop_idle_session(&self) -> Option<Arc<Session>> {
        let mut pool = self.idle_pool.lock();
        while let Some((_, sess)) = pool.pop_last() {
            if !sess.is_closed() {
                return Some(sess);
            }
        }
        None
    }

    async fn create_session(self: &Arc<Self>) -> Result<Arc<Session>> {
        let io = (self.dial_fn)().await?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let session = Session::new_client(
            seq,
            io,
            &self.password,
            &self.client_metadata,
            self.shared_padding.clone(),
        )
        .await?;
        self.all_sessions.lock().push(Arc::clone(&session));
        Ok(session)
    }

    pub async fn ensure_min_idle(self: &Arc<Self>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        loop {
            let idle = {
                let mut pool = self.idle_pool.lock();
                pool.retain(|_, s| !s.is_closed());
                pool.len()
            };
            if idle >= self.min_idle_session {
                break;
            }
            match self.create_session().await {
                Ok(s) => {
                    s.touch_idle();
                    self.idle_pool.lock().insert(s.seq(), s);
                }
                Err(e) => {
                    debug!("anytls min-idle-session prewarm failed: {e}");
                    break;
                }
            }
        }
    }

    pub async fn idle_cleanup(self: &Arc<Self>) {
        let now = Instant::now();
        let to_close: Vec<Arc<Session>> = {
            let mut pool = self.idle_pool.lock();
            pool.retain(|_, s| !s.is_closed());
            let mut close = Vec::new();
            let mut active_count = 0usize;
            // Newest session first (`seq` descending, matching `sing-anytls` `MaxUint64 - seq`).
            let keys: Vec<u64> = pool.keys().copied().rev().collect();
            for key in keys {
                let Some(sess) = pool.get(&key) else {
                    continue;
                };
                let expired = sess
                    .idle_since()
                    .is_some_and(|t| now.duration_since(t) >= self.idle_timeout);
                if !expired {
                    active_count += 1;
                    continue;
                }
                if active_count < self.min_idle_session {
                    sess.touch_idle();
                    active_count += 1;
                    continue;
                }
                if let Some(s) = pool.remove(&key) {
                    close.push(s);
                }
            }
            close
        };

        for s in to_close {
            s.close().await;
        }
        self.all_sessions.lock().retain(|s| !s.is_closed());
        if self.min_idle_session > 0 {
            self.ensure_min_idle().await;
        }
    }

    pub async fn reset(&self) {
        let drained: Vec<Arc<Session>> = {
            self.idle_pool.lock().clear();
            std::mem::take(&mut *self.all_sessions.lock())
        };
        for s in drained {
            s.close().await;
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let drained: Vec<Arc<Session>> = {
            self.idle_pool.lock().clear();
            std::mem::take(&mut *self.all_sessions.lock())
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            for s in drained {
                handle.spawn(async move {
                    s.close().await;
                });
            }
        }
    }
}

impl Drop for SessionClient {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}
