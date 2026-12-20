//! Client-side decisions around the dirtls splice attempt, following
//! jadrens/Xray-core proxy/vless/outbound/ech_splice.go.
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Ports whose protocol is not TLS-first. A splice attempt is skipped at once.
pub const PLAINTEXT: [u16; 13] = [
    21, 22, 23, 25, 80, 110, 143, 587, 3306, 5432, 6379, 11211, 27017,
];
const WINDOW: Duration = Duration::from_secs(30);
const ENTRIES: usize = 4096;

#[derive(Clone, Copy)]
struct Entry {
    until: Instant,
    backoff: Duration,
    // One early close is only remembered; the second one inside WINDOW skips.
    pending: bool,
    server_first: bool,
}

/// Per-destination skip list with a fixed or doubling lifetime.
pub struct Cache {
    ttl: Duration,
    max: Duration,
    entries: Mutex<HashMap<(String, u16), Entry>>,
}
impl Cache {
    pub fn new(ttl: Duration, max: Duration) -> Self {
        Self {
            ttl,
            max,
            entries: Mutex::default(),
        }
    }
    /// `Some(server_first)` while the destination must not be spliced.
    pub fn lookup(&self, host: &str, port: u16, now: Instant) -> Option<bool> {
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(&(host.to_ascii_lowercase(), port))?;
        (!entry.pending && now < entry.until).then_some(entry.server_first)
    }
    fn store(
        entries: &mut HashMap<(String, u16), Entry>,
        key: (String, u16),
        e: Entry,
        now: Instant,
    ) {
        if entries.len() >= ENTRIES && !entries.contains_key(&key) {
            entries.retain(|_, entry| now < entry.until);
            if entries.len() >= ENTRIES {
                // Full of live entries: drop the one that expires first.
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, e)| e.until)
                    .map(|(k, _)| k.clone())
                {
                    entries.remove(&oldest);
                }
            }
        }
        entries.insert(key, e);
    }
    pub fn mark(&self, host: &str, port: u16, now: Instant) {
        let entry = Entry {
            until: now + self.ttl,
            backoff: Duration::ZERO,
            pending: false,
            server_first: false,
        };
        let mut entries = self.entries.lock().unwrap();
        Self::store(&mut entries, (host.to_ascii_lowercase(), port), entry, now);
    }
    pub fn mark_early_close(&self, host: &str, port: u16, now: Instant) {
        let key = (host.to_ascii_lowercase(), port);
        let mut entries = self.entries.lock().unwrap();
        let mut entry = Entry {
            until: now + WINDOW,
            backoff: Duration::ZERO,
            pending: true,
            server_first: false,
        };
        match entries.get(&key) {
            Some(prev) if now < prev.until && !prev.pending => return,
            Some(prev) if now < prev.until => {
                entry.until = now + self.ttl;
                entry.pending = false;
            }
            _ => {}
        }
        Self::store(&mut entries, key, entry, now);
    }
    pub fn mark_backoff(&self, host: &str, port: u16, now: Instant, server_first: bool) {
        let key = (host.to_ascii_lowercase(), port);
        let mut entries = self.entries.lock().unwrap();
        let mut ttl = self.ttl;
        if let Some(prev) = entries.get(&key) {
            if !prev.pending && now < prev.until {
                return; // Concurrent attempts share one cooldown.
            }
            if prev.backoff > Duration::ZERO && now.saturating_duration_since(prev.until) < self.max
            {
                ttl = (prev.backoff * 2).min(self.max);
            }
        }
        let entry = Entry {
            until: now + ttl,
            backoff: ttl,
            pending: false,
            server_first,
        };
        Self::store(&mut entries, key, entry, now);
    }
    pub fn clear(&self, host: &str, port: u16) {
        self.entries
            .lock()
            .unwrap()
            .remove(&(host.to_ascii_lowercase(), port));
    }
}

/// Stops splicing through one server after repeated post-ServerHello failures.
#[derive(Default)]
pub struct Breaker(Mutex<State>);
#[derive(Default)]
struct State {
    fails: u32,
    first: Option<Instant>,
    open: Option<Instant>,
    backoff: Duration,
}
impl Breaker {
    pub fn is_open(&self, now: Instant) -> bool {
        self.0.lock().unwrap().open.is_some_and(|until| now < until)
    }
    pub fn success(&self) {
        *self.0.lock().unwrap() = State::default();
    }
    /// Returns true when this failure opened the breaker.
    pub fn failure(&self, now: Instant) -> bool {
        let mut state = self.0.lock().unwrap();
        if state.open.is_some_and(|until| now < until) {
            return false;
        }
        if state
            .first
            .is_none_or(|first| now.duration_since(first) > WINDOW)
        {
            (state.fails, state.first) = (1, Some(now));
            return false;
        }
        state.fails += 1;
        if state.fails < 2 {
            return false;
        }
        state.backoff = if state.backoff.is_zero() {
            Duration::from_secs(30)
        } else {
            (state.backoff * 2).min(Duration::from_secs(300))
        };
        state.open = Some(now + state.backoff);
        (state.fails, state.first) = (0, None);
        true
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Verdict {
    Open,
    Healthy,
    /// The client answered the spliced ServerHello with fatal bad_record_mac.
    Failed,
}
/// Watches the client's first records after a spliced ServerHello.
pub struct Tracker {
    pending: Vec<u8>,
    skip: usize,
    bytes: usize,
    app: usize,
    settled: bool,
    failed: bool,
    since: Instant,
}
impl Tracker {
    pub fn new(now: Instant) -> Self {
        Self {
            pending: Vec::new(),
            skip: 0,
            bytes: 0,
            app: 0,
            settled: false,
            failed: false,
            since: now,
        }
    }
    pub fn feed(&mut self, data: &[u8]) -> Verdict {
        if self.settled || data.is_empty() {
            return Verdict::Open;
        }
        self.bytes += data.len();
        let mut merged;
        let mut b: &[u8] = if self.pending.is_empty() {
            data
        } else {
            merged = std::mem::take(&mut self.pending);
            merged.extend_from_slice(data);
            merged.as_slice()
        };
        let settle = |this: &mut Self, verdict| {
            this.settled = true;
            if verdict == Verdict::Failed {
                this.failed = true;
            }
            verdict
        };
        while !b.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(b.len());
                self.skip -= n;
                b = &b[n..];
                continue;
            }
            let kind = b[0];
            if !matches!(kind, 20 | 21 | 23) {
                return settle(self, Verdict::Healthy);
            }
            let need = match kind {
                20 => 6,
                21 => 7,
                _ => 5,
            };
            if b.len() < need {
                if b.len() >= 5 && (b[1] != 3 || !(1..=4).contains(&b[2])) {
                    return settle(self, Verdict::Healthy);
                }
                self.pending = b.to_vec();
                break;
            }
            let len = u16::from_be_bytes([b[3], b[4]]) as usize;
            if b[1] != 3 || !(1..=4).contains(&b[2]) {
                return settle(self, Verdict::Healthy);
            }
            match kind {
                20 if len == 1 => b = &b[6..],
                21 if len == 2 && b[5] == 2 && b[6] != 20 => return Verdict::Open,
                21 if len == 2 && b[5] == 2 => return settle(self, Verdict::Failed),
                20 | 21 => return settle(self, Verdict::Healthy),
                _ => {
                    self.app += 1;
                    if self.app >= 2 || self.bytes > 128 {
                        return settle(self, Verdict::Healthy);
                    }
                    let total = 5 + len;
                    self.skip = total.saturating_sub(b.len());
                    b = &b[total.min(b.len())..];
                }
            }
        }
        if self.bytes > 128 {
            return settle(self, Verdict::Healthy);
        }
        Verdict::Open
    }
    /// True when the stream died right after the ServerHello: the client sent
    /// almost nothing and gave up within five seconds.
    pub fn early_close(&mut self, now: Instant) -> bool {
        if std::mem::replace(&mut self.settled, true) {
            return false;
        }
        self.bytes > 0
            && self.app <= 1
            && self.bytes < 40
            && now.duration_since(self.since) < Duration::from_secs(5)
    }
    /// True once the client's first records passed without fatal bad_record_mac.
    pub fn is_healthy(&self) -> bool {
        self.settled && !self.failed
    }
    /// True when the upstream connection was abruptly reset before a
    /// post-handshake response completed (e.g., an on-path injected TCP RST
    /// triggered by a burst upload right after a spliced ServerHello).
    pub fn is_upstream_reset(
        &self,
        now: Instant,
        uplink_bytes: usize,
        downlink_after_uplink: usize,
    ) -> bool {
        if self.failed || uplink_bytes == 0 {
            return false;
        }
        downlink_after_uplink == 0
            || (now.duration_since(self.since) < Duration::from_secs(10)
                && uplink_bytes >= 16384
                && downlink_after_uplink < 4096)
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Kind {
    Tls13,
    /// HelloRetryRequest: the origin speaks TLS 1.3 but this hello cannot be spliced.
    Retry,
    Alert,
    /// A complete answer that is not TLS 1.3 (TLS 1.2 or not TLS at all).
    Other,
    Incomplete,
}
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
/// Classifies the first bytes an origin sent in response to a ClientHello.
/// The ServerHello may span several handshake records.
pub fn classify(data: &[u8]) -> Kind {
    let Some(&kind) = data.first() else {
        return Kind::Incomplete;
    };
    if kind == 21 {
        return match data.len() {
            0..5 => Kind::Incomplete,
            _ if data[1] != 3 => Kind::Other,
            _ => Kind::Alert,
        };
    }
    if kind != 22 {
        return Kind::Other;
    }
    let mut handshake = Vec::new();
    let mut rest = data;
    loop {
        if rest.len() < 5 {
            return Kind::Incomplete;
        }
        let n = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if rest[0] != 22 || rest[1] != 3 || rest[2] > 4 || !(1..=16384).contains(&n) {
            return Kind::Other;
        }
        let Some(body) = rest.get(5..5 + n) else {
            return Kind::Incomplete;
        };
        handshake.extend_from_slice(body);
        rest = &rest[5 + n..];
        if handshake[0] != 2 {
            return Kind::Other;
        }
        if handshake.len() < 4 {
            continue;
        }
        let size = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        if !(38..=16380).contains(&size) {
            return Kind::Other;
        }
        if let Some(body) = handshake.get(4..4 + size) {
            return match crate::hello::check_server_hello(body) {
                Ok(()) => Kind::Tls13,
                Err(_) if body[2..34] == RETRY => Kind::Retry,
                Err(_) => Kind::Other,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_backoff_and_early_close() {
        let cache = Cache::new(Duration::from_secs(30), Duration::from_secs(600));
        let t = Instant::now();
        assert_eq!(cache.lookup("a.example", 443, t), None);
        // The first early close is only a warning, the second skips.
        cache.mark_early_close("A.example", 443, t);
        assert_eq!(cache.lookup("a.example", 443, t), None);
        cache.mark_early_close("a.example", 443, t + Duration::from_secs(1));
        assert_eq!(
            cache.lookup("a.example", 443, t + Duration::from_secs(2)),
            Some(false)
        );
        assert_eq!(
            cache.lookup("a.example", 444, t + Duration::from_secs(2)),
            None
        );
        assert_eq!(
            cache.lookup("a.example", 443, t + Duration::from_secs(40)),
            None
        );
        // An early close outside the window starts over.
        cache.mark_early_close("b.example", 443, t);
        cache.mark_early_close("b.example", 443, t + Duration::from_secs(31));
        assert_eq!(
            cache.lookup("b.example", 443, t + Duration::from_secs(32)),
            None
        );
        // Backoff doubles per expired cooldown, is shared while live, and is capped.
        let mut now = t;
        for expected in [30, 60, 120, 240, 480, 600, 600] {
            cache.mark_backoff("c.example", 22, now, true);
            cache.mark_backoff("c.example", 22, now, false);
            let last = now + Duration::from_secs(expected - 1);
            assert_eq!(cache.lookup("c.example", 22, last), Some(true));
            now += Duration::from_secs(expected);
            assert_eq!(cache.lookup("c.example", 22, now), None);
        }
        cache.mark("d.example", 443, t);
        cache.clear("D.example", 443);
        assert_eq!(cache.lookup("d.example", 443, t), None);
        for i in 0..5000 {
            cache.mark(&format!("{i}.example"), 443, t);
        }
        assert_eq!(cache.entries.lock().unwrap().len(), ENTRIES);
    }
    #[test]
    fn breaker_opens_after_two_failures_and_resets() {
        let breaker = Breaker::default();
        let t = Instant::now();
        assert!(!breaker.failure(t));
        assert!(!breaker.failure(t + Duration::from_secs(31)));
        assert!(breaker.failure(t + Duration::from_secs(40)));
        assert!(breaker.is_open(t + Duration::from_secs(69)));
        assert!(!breaker.is_open(t + Duration::from_secs(70)));
        assert!(!breaker.failure(t + Duration::from_secs(71)));
        assert!(breaker.failure(t + Duration::from_secs(72)));
        assert!(breaker.is_open(t + Duration::from_secs(131)));
        breaker.success();
        assert!(!breaker.is_open(t + Duration::from_secs(73)));
    }
    #[test]
    fn tracker_detects_bad_record_mac_and_early_close() {
        let t = Instant::now();
        let mut tracker = Tracker::new(t);
        assert_eq!(tracker.feed(&[20, 3, 3, 0, 1]), Verdict::Open);
        assert_eq!(tracker.feed(&[1, 21, 3, 3, 0, 2, 2]), Verdict::Open);
        assert_eq!(tracker.feed(&[20]), Verdict::Failed);
        assert_eq!(tracker.feed(&[23, 3, 3, 0, 1, 0]), Verdict::Open);
        assert!(!tracker.early_close(t));

        // Another fatal alert leaves the decision to the teardown check.
        let mut tracker = Tracker::new(t);
        assert_eq!(tracker.feed(&[21, 3, 3, 0, 2, 2, 40]), Verdict::Open);
        assert!(tracker.early_close(t + Duration::from_secs(1)));
        let mut tracker = Tracker::new(t);
        tracker.feed(&[21, 3, 3, 0, 2, 2, 40]);
        assert!(!tracker.early_close(t + Duration::from_secs(6)));

        let mut tracker = Tracker::new(t);
        assert_eq!(tracker.feed(&[23, 3, 3, 0, 30]), Verdict::Open);
        assert_eq!(tracker.feed(&[0; 30]), Verdict::Open);
        assert_eq!(tracker.feed(&[23, 3, 3, 0, 9]), Verdict::Healthy);
        assert!(!tracker.early_close(t));
        assert_eq!(Tracker::new(t).feed(&[0; 200]), Verdict::Healthy);
        assert!(!Tracker::new(t).early_close(t));
    }
    #[test]
    fn tracker_detects_upstream_reset_after_healthy_uplink() {
        let t = Instant::now();
        let mut tracker = Tracker::new(t);
        let mut app_record = vec![23, 3, 3, 0, 200];
        app_record.extend([0x55; 200]);
        assert_eq!(tracker.feed(&app_record), Verdict::Healthy);
        assert!(tracker.is_healthy());
        // Mid-upload RST with zero post-uplink downlink bytes must trigger.
        assert!(tracker.is_upstream_reset(t + Duration::from_millis(300), 65536, 0));
        // Mid-upload burst RST even after a small NewSessionTicket (< 4 KiB) within 10s.
        assert!(tracker.is_upstream_reset(t + Duration::from_millis(300), 65536, 256));
        // Substantial post-uplink downlink (>= 4 KiB) is not treated as an early reset.
        assert!(!tracker.is_upstream_reset(t + Duration::from_millis(300), 65536, 4096));
        // Small upload after a non-empty downlink is not treated as a burst-upload reset.
        assert!(!tracker.is_upstream_reset(t + Duration::from_millis(300), 512, 256));
        // After 10s, a burst upload that already saw downlink bytes does not trigger.
        assert!(!tracker.is_upstream_reset(t + Duration::from_secs(11), 65536, 256));
        // Zero uplink bytes never triggers.
        assert!(!tracker.is_upstream_reset(t + Duration::from_millis(300), 0, 0));
        // Already failed with bad_record_mac does not double-count.
        let mut failed = Tracker::new(t);
        assert_eq!(failed.feed(&[21, 3, 3, 0, 2, 2, 20]), Verdict::Failed);
        assert!(!failed.is_healthy());
        assert!(!failed.is_upstream_reset(t + Duration::from_millis(100), 65536, 0));
    }
    #[test]
    fn classifies_first_origin_bytes() {
        let hello = |random: [u8; 32], tls13: bool| {
            let mut body = vec![3, 3];
            body.extend(random);
            body.extend([0, 0x13, 1, 0]);
            body.extend(if tls13 {
                vec![0, 6, 0, 43, 0, 2, 3, 4]
            } else {
                vec![0, 5, 0xff, 1, 0, 1, 0]
            });
            let mut record = vec![22, 3, 3, 0, body.len() as u8 + 4, 2, 0, 0, body.len() as u8];
            record.extend(body);
            record
        };
        let good = hello([7; 32], true);
        assert_eq!(classify(&good), Kind::Tls13);
        assert_eq!(classify(&good[..good.len() - 1]), Kind::Incomplete);
        assert_eq!(classify(&[]), Kind::Incomplete);
        assert_eq!(classify(&hello(RETRY, true)), Kind::Retry);
        assert_eq!(classify(&hello([7; 32], false)), Kind::Other);
        assert_eq!(classify(&[21, 3, 3, 0, 2, 2, 40]), Kind::Alert);
        assert_eq!(classify(b"SSH-2.0-OpenSSH"), Kind::Other);
        assert_eq!(classify(b"HTTP/1.1 400 Bad Request"), Kind::Other);
    }
}
