use crate::config::Id;
use anyhow::{Context, Result, ensure};
use bytes::{Buf, BytesMut};
use rand::Rng;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const VISION_FLOW: &str = "xtls-rprx-vision";

#[derive(Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Seed {
    #[serde(default)]
    packets: usize,
    #[serde(default)]
    regular_min: usize,
    regular_max: Option<usize>,
    #[serde(default)]
    long_min: usize,
    long_max: Option<usize>,
    #[serde(default)]
    delay_min_ms: u64,
    #[serde(default)]
    delay_max_ms: u64,
    #[serde(default)]
    interval_ms: u64,
    #[serde(default)]
    scheme: Vec<String>,
    #[serde(skip)]
    sizes: BTreeMap<usize, (usize, usize)>,
}
impl Seed {
    pub fn standard() -> Self {
        Self {
            packets: 1,
            ..Self::default()
        }
    }
    pub(crate) fn with_scheme(scheme: Vec<String>) -> Self {
        Self {
            scheme,
            ..Self::default()
        }
    }
    pub fn checked(mut self) -> Result<Self> {
        ensure!(
            self.packets <= 64 && (self.packets > 0 || !self.scheme.is_empty()),
            "invalid Vision packet count"
        );
        for (min, max) in [
            (self.regular_min, self.regular_max.unwrap_or(256)),
            (self.long_min, self.long_max.unwrap_or(512)),
        ] {
            ensure!(min <= max && max <= 2048, "invalid Vision padding limits");
        }
        ensure!(
            self.delay_min_ms <= self.delay_max_ms
                && self.delay_max_ms <= 100
                && self.interval_ms <= 100,
            "invalid Vision timing"
        );
        let mut stop = None;
        for rule in self.scheme.drain(..) {
            let (index, range) = rule.split_once('=').context("invalid Vision rule")?;
            if index == "stop" {
                let count = range.parse::<usize>()?;
                ensure!(
                    stop.replace(count).is_none() && (1..=64).contains(&count),
                    "invalid Vision stop"
                );
                continue;
            }
            let i = index.parse::<usize>()?;
            let (a, b) = range.split_once('-').unwrap_or((range, range));
            let (a, b) = (a.parse::<usize>()?, b.parse::<usize>()?);
            let overhead = if i == 0 { 21 } else { 5 };
            ensure!(
                i < 64
                    && a > overhead
                    && a <= b
                    && b <= 8192
                    && self.sizes.insert(i, (a, b)).is_none(),
                "invalid Vision frame size"
            );
        }
        self.packets = stop.unwrap_or_else(|| {
            self.packets
                .max(self.sizes.keys().next_back().map_or(0, |i| i + 1))
        });
        ensure!(
            self.sizes.keys().all(|i| *i < self.packets),
            "Vision rule after stop"
        );
        Ok(self)
    }
}

pub const CONTINUE: u8 = 0;
pub const END: u8 = 1;
/// CommandPaddingDirect: after this frame the sender writes below the outer TLS layer.
pub const DIRECT: u8 = 2;
// One Vision frame never exceeds an Xray buffer.
const FRAME: usize = 8192;

/// Moves one direction of a transport below its record layer. The Vision
/// writer sets `write` after flushing the direct frame, the reader sets `read`
/// after validating one.
#[derive(Default)]
pub struct Switch {
    pub read: AtomicBool,
    pub write: AtomicBool,
}

/// Inner TLS state shared by both directions of one Vision stream
/// (Xray `TrafficState`).
pub struct Traffic {
    filter: i32,
    tls: bool,
    tls12: bool,
    xtls: bool,
    cipher: u16,
    hello: i32,
}
impl Default for Traffic {
    fn default() -> Self {
        Self {
            filter: 8,
            tls: false,
            tls12: false,
            xtls: false,
            cipher: 0,
            hello: -1,
        }
    }
}
impl Traffic {
    pub fn shared() -> Arc<Mutex<Self>> {
        Arc::default()
    }
    /// State of an in-place upgraded stream: the inner protocol is known to
    /// be TLS 1.2 or a retried TLS 1.3 handshake, and is not inspected.
    pub fn legacy() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            filter: 0,
            tls: true,
            tls12: true,
            ..Self::default()
        }))
    }
    // Xray XtlsFilterTls: look at the first packets of either direction.
    fn inspect(&mut self, data: &[u8]) {
        if self.filter <= 0 {
            return;
        }
        self.filter -= 1;
        if data.len() >= 6 {
            if data[..3] == [22, 3, 3] && data[5] == 2 {
                self.hello = i32::from(u16::from_be_bytes([data[3], data[4]])) + 5;
                (self.tls12, self.tls) = (true, true);
                if data.len() >= 79 && self.hello >= 79 {
                    let at = 43 + data[43] as usize + 1;
                    if let Some(cipher) = data.get(at..at + 2) {
                        self.cipher = u16::from_be_bytes([cipher[0], cipher[1]]);
                    }
                }
            } else if data[..2] == [22, 3] && data[5] == 1 {
                self.tls = true;
            }
        }
        if self.hello > 0 {
            let end = (self.hello as usize).min(data.len());
            self.hello -= data.len().min(i32::MAX as usize) as i32;
            if data[..end].windows(6).any(|w| w == [0, 43, 0, 2, 3, 4]) {
                // TLS_AES_128_CCM_8_SHA256 is excluded by Xray as well.
                self.xtls = matches!(self.cipher, 0x1301..=0x1304);
                self.filter = 0;
            } else if self.hello <= 0 {
                self.filter = 0;
            }
        }
    }
}

/// Incremental TLS record framing of one direction of the inner stream.
#[derive(Default)]
pub struct Records {
    header: [u8; 5],
    have: usize,
    body: usize,
    kind: u8,
    seen: bool,
    app: bool,
    invalid: bool,
}
impl Records {
    pub fn scan(&mut self, mut data: &[u8], ciphertext: bool) {
        while !data.is_empty() && !self.invalid {
            if self.body > 0 {
                let n = self.body.min(data.len());
                self.body -= n;
                data = &data[n..];
                continue;
            }
            self.header[self.have] = data[0];
            self.have += 1;
            data = &data[1..];
            if self.have < 5 {
                continue;
            }
            self.have = 0;
            let [kind, major, minor, a, b] = self.header;
            self.kind = kind;
            self.body = u16::from_be_bytes([a, b]) as usize;
            let kinds = if ciphertext { 23..=23 } else { 20..=23 };
            if !kinds.contains(&kind)
                || major != 3
                || minor > 4
                || !(1..=16640).contains(&self.body)
            {
                self.invalid = true;
            }
            self.seen = true;
            self.app |= kind == 23;
        }
    }
    /// All bytes so far are whole records and the handshake has moved to
    /// encrypted records, so the next byte starts TLS 1.3 ciphertext.
    pub fn boundary(&self) -> bool {
        !self.invalid && self.app && self.have == 0 && self.body == 0
    }
    /// Whether a peer's `CommandPaddingDirect` frame is valid at this point:
    /// - `boundary()`: exact record boundary after a type-23 record (Xray).
    /// - `self.app && self.kind == 23` (`have == 0`): sing-vmess (sing-box /
    ///   Mihomo) reads from a 4096-byte buffer and emits `DIRECT` on the first
    ///   4096-byte chunk of a >4 KiB TLS 1.3 ApplicationData record, sending
    ///   the remaining `self.body` bytes of that record raw immediately after.
    /// - `xtls && self.seen && self.body == 0`: exact handshake/CCS boundary
    ///   once TLS 1.3 XTLS has been negotiated on shared `Traffic`.
    pub fn direct_switch_ok(&self, xtls: bool) -> bool {
        !self.invalid
            && self.have == 0
            && ((self.app && (self.body == 0 || self.kind == 23))
                || (xtls && self.seen && self.body == 0))
    }
}

pub struct Writer<W> {
    socket: W,
    id: Id,
    seed: Seed,
    frame: usize,
    padding: bool,
    traffic: Arc<Mutex<Traffic>>,
    switch: Option<Arc<Switch>>,
    records: Records,
}
impl<W: AsyncWrite + Unpin> Writer<W> {
    /// Padding only. CommandPaddingDirect is never emitted.
    pub fn new(socket: W, id: Id, seed: Seed) -> Self {
        Self::with(socket, id, seed, Traffic::shared(), None)
    }
    /// `switch` is the transport the frames are written to. `None` disables
    /// direct copy (Xray `DisableXtls`).
    pub fn with(
        socket: W,
        id: Id,
        seed: Seed,
        traffic: Arc<Mutex<Traffic>>,
        switch: Option<Arc<Switch>>,
    ) -> Self {
        Self {
            socket,
            id,
            seed,
            frame: 0,
            padding: true,
            traffic,
            switch,
            records: Records::default(),
        }
    }
    #[cfg(any(test, target_os = "linux", target_os = "android"))]
    pub fn direct(&self) -> bool {
        self.switch
            .as_ref()
            .is_some_and(|switch| switch.write.load(Ordering::Acquire))
    }
    pub async fn send(&mut self, mut data: &[u8]) -> Result<()> {
        if !self.padding || data.is_empty() {
            self.socket.write_all(data).await?;
            self.socket.flush().await?;
            return Ok(());
        }
        // Decide once per write how its last frame ends, like Xray's VisionWriter.
        let (tls, last) = {
            let mut traffic = self.traffic.lock().unwrap();
            traffic.inspect(data);
            self.records.scan(data, false);
            // Without a switchable transport this is Xray's DisableXtls.
            let last = if traffic.xtls && self.switch.is_some() {
                if self.records.boundary() {
                    DIRECT
                } else if self.records.invalid {
                    END
                } else {
                    CONTINUE
                }
            } else if traffic.tls && (self.records.app || self.records.invalid)
                || !traffic.tls12 && traffic.filter <= 1
            {
                END
            } else {
                CONTINUE
            };
            (traffic.tls, last)
        };
        while self.padding && !data.is_empty() {
            let mut frame = Vec::new();
            if self.frame == 0 {
                frame.extend(self.id);
            }
            let seed = &self.seed;
            let overhead = frame.len() + 5;
            let room = FRAME - overhead;
            let (n, pad) = if let Some(&(min, max)) = seed.sizes.get(&self.frame) {
                let size = rand::thread_rng()
                    .gen_range(min..=max)
                    .saturating_sub(overhead)
                    .max(1);
                (data.len().min(size), size.saturating_sub(data.len()))
            } else if tls || data.starts_with(&[22, 3]) {
                if seed.long_min == 0 && seed.long_max.is_none() {
                    // Xray default seed {900, 500, 900, 256}.
                    let n = data.len().min(room);
                    let pad = if n < 900 {
                        rand::thread_rng().gen_range(0..500) + 900 - n
                    } else {
                        rand::thread_rng().gen_range(0..256)
                    };
                    (n, pad.min(room - n))
                } else {
                    let pad =
                        rand::thread_rng().gen_range(seed.long_min..=seed.long_max.unwrap_or(512));
                    (data.len().min(room - pad), pad)
                }
            } else {
                let pad = rand::thread_rng()
                    .gen_range(seed.regular_min..=seed.regular_max.unwrap_or(256));
                (data.len().min(room - pad), pad)
            };
            let delay = rand::thread_rng().gen_range(seed.delay_min_ms..=seed.delay_max_ms)
                + if self.frame == 0 { 0 } else { seed.interval_ms };
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.frame += 1;
            // Without inner TLS the configured packet count ends padding.
            let command = if !tls && self.frame >= seed.packets {
                END
            } else if n == data.len() {
                last
            } else {
                CONTINUE
            };
            frame.push(command);
            frame.extend((n as u16).to_be_bytes());
            frame.extend((pad as u16).to_be_bytes());
            frame.extend(&data[..n]);
            frame.resize(frame.len() + pad, 0);
            self.socket.write_all(&frame).await?;
            data = &data[n..];
            self.padding = command == CONTINUE;
            if command == DIRECT {
                // Everything up to here must leave through the outer TLS layer
                // before the first raw byte.
                self.socket.flush().await?;
                if let Some(switch) = &self.switch {
                    switch.write.store(true, Ordering::Release);
                }
            }
        }
        self.socket.write_all(data).await?;
        self.socket.flush().await?;
        Ok(())
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        Ok(self.socket.shutdown().await?)
    }
}

pub struct Reader<R> {
    socket: R,
    id: Option<Id>,
    response: bool,
    padded: bool,
    buffer: BytesMut,
    traffic: Arc<Mutex<Traffic>>,
    switch: Option<Arc<Switch>>,
    records: Records,
    direct: bool,
    uplink: bool,
}
impl<R: AsyncRead + Unpin> Reader<R> {
    /// Padding only. CommandPaddingDirect is rejected.
    /// An in-place upgraded stream carries no VLESS response header.
    pub fn bare(mut self) -> Self {
        self.response = false;
        self
    }
    pub fn new(socket: R, id: Id, response: bool) -> Self {
        Self::with(socket, id, response, Traffic::shared(), None)
    }
    /// `response` is true on the client, which also means the stream is the
    /// downlink. Uplink direct bytes are validated as TLS ciphertext records.
    pub fn with(
        socket: R,
        id: Id,
        response: bool,
        traffic: Arc<Mutex<Traffic>>,
        switch: Option<Arc<Switch>>,
    ) -> Self {
        Self {
            socket,
            id: Some(id),
            response,
            padded: true,
            buffer: BytesMut::new(),
            traffic,
            switch,
            records: Records::default(),
            direct: false,
            uplink: !response,
        }
    }
    #[cfg(test)]
    pub fn direct(&self) -> bool {
        self.direct
    }
    // Preserve partial headers and payloads when a concurrent UDP send wins select!.
    async fn fill(&mut self, size: usize) -> Result<bool> {
        while self.buffer.len() < size {
            self.buffer.reserve(32768);
            if self.socket.read_buf(&mut self.buffer).await? == 0 {
                ensure!(self.buffer.is_empty(), "truncated Vision frame");
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub async fn read(&mut self) -> Result<Option<BytesMut>> {
        if self.response {
            ensure!(
                self.fill(2).await? && self.buffer[0] == 0,
                "invalid VLESS response"
            );
            let addons_len = self.buffer[1] as usize;
            ensure!(
                self.fill(2 + addons_len).await?,
                "truncated VLESS response addons"
            );
            if addons_len > 0 {
                crate::vless::decode_addons(&self.buffer[2..2 + addons_len])
                    .context("invalid VLESS response addons")?;
            }
            self.buffer.advance(2 + addons_len);
            self.response = false;
        }
        if let Some(id) = self.id {
            // The peer ended the stream without sending any data.
            if !self.fill(16).await? {
                return Ok(None);
            }
            ensure!(self.buffer[..16] == id, "invalid Vision header");
            self.buffer.advance(16);
            self.id = None;
        }
        loop {
            if !self.padded {
                if !self.fill(1).await? {
                    ensure!(
                        !(self.direct
                            && self.uplink
                            && (self.records.have != 0 || self.records.body != 0)),
                        "truncated Vision direct TLS record"
                    );
                    return Ok(None);
                }
                let data = self.buffer.split();
                if self.direct && self.uplink {
                    self.records.scan(&data, true);
                    ensure!(!self.records.invalid, "Vision direct uplink is not TLS");
                }
                return Ok(Some(data));
            }
            if !self.fill(5).await? {
                return Ok(None);
            }
            let command = self.buffer[0];
            ensure!(command <= DIRECT, "unsupported Vision command");
            let len = u16::from_be_bytes([self.buffer[1], self.buffer[2]]) as usize;
            let pad = u16::from_be_bytes([self.buffer[3], self.buffer[4]]) as usize;
            ensure!(self.fill(5 + len + pad).await?, "incomplete Vision body");
            self.buffer.advance(5);
            let content = self.buffer.split_to(len);
            self.buffer.advance(pad);
            let xtls = {
                let mut traffic = self.traffic.lock().unwrap();
                traffic.inspect(&content);
                traffic.xtls
            };
            self.records.scan(&content, false);
            self.padded = command == CONTINUE;
            if command == DIRECT {
                let switch = self
                    .switch
                    .as_ref()
                    .context("Vision direct copy rejected when XTLS is disabled")?;
                ensure!(
                    self.buffer.is_empty() && self.records.direct_switch_ok(xtls),
                    "Vision direct copy outside a TLS record boundary"
                );
                switch.read.store(true, Ordering::Release);
                self.direct = true;
                // Keep `self.records` (preserving any remaining `body` of an
                // in-flight type-23 record split at 4096 B by sing-vmess) so
                // raw uplink validation stays record-synchronized.
            }
            if len > 0 {
                return Ok(Some(content));
            }
        }
    }
}
