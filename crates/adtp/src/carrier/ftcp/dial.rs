//! The client side of a Fake-TCP handshake: what waits for it, and its SYNs.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;

use super::fastopen::{COOKIE_OPTION_LEN, Outcome, PATHS, Tfo};

/// Packets held while the handshake is under way.
pub(crate) const MAX_WAITING: usize = 32;
/// Shortest gap between SYNs when the caller keeps sending.
const SYN_MIN_INTERVAL: Duration = Duration::from_millis(120);
/// First timer-driven SYN repeat; doubles each time.
const SYN_RTO: Duration = Duration::from_millis(250);
const SYN_TIMER_RETRIES: u32 = 5;

/// What a SYN carries besides the usual.
#[derive(Debug, Default)]
pub(crate) struct Syn {
    pub(crate) tfo: Tfo,
    /// Length-prefixed packets.
    pub(crate) payload: Bytes,
}

#[derive(Debug, Default)]
pub(crate) struct Dial {
    /// The server, if Fast Open is on.
    fast_open: Option<SocketAddr>,
    waiting: VecDeque<Bytes>,
    /// Packets inside the first SYN. They wait again if the server does not take them.
    in_syn: VecDeque<Bytes>,
    /// Payload of the first SYN.
    syn_len: u32,
    /// The first SYN had the option.
    tried: bool,
    /// A SYN without the option went out.
    plain: bool,
    last_syn: Option<Instant>,
    timer_retries: u32,
}

fn framed_len(packet: &[u8]) -> usize {
    packet.len() + 2
}

/// Bytes that a SYN with a cookie can carry to a server. `None` without a cookie.
pub(crate) fn room(server: SocketAddr, mss: u16, now: Instant) -> Option<usize> {
    match PATHS.offer(server, now) {
        (Tfo::Cookie(_), theirs) => {
            // The MSS does not count options.
            Some(usize::from(mss.min(theirs)).saturating_sub(12 + COOKIE_OPTION_LEN))
        }
        _ => None,
    }
}

impl Dial {
    pub(crate) fn new(fast_open: Option<SocketAddr>) -> Self {
        Self {
            fast_open,
            ..Self::default()
        }
    }

    pub(crate) fn waiting(&self) -> usize {
        self.waiting.len() + self.in_syn.len()
    }

    /// Hold packets until the handshake is complete. Returns the SYN that is due.
    pub(crate) fn send(&mut self, packets: &[&[u8]], mss: u16, now: Instant) -> Option<Syn> {
        self.timer_retries = 0;
        for packet in packets {
            // The caller repeats what stays unanswered, and once is enough.
            if self.waiting.iter().chain(&self.in_syn).any(|p| p == packet) {
                continue;
            }
            if self.waiting.len() >= MAX_WAITING {
                self.waiting.pop_front();
            }
            self.waiting.push_back(Bytes::copy_from_slice(packet));
        }
        self.last_syn
            .is_none_or(|t| now.saturating_duration_since(t) >= SYN_MIN_INTERVAL)
            .then(|| self.syn(mss, now))
    }

    fn syn(&mut self, mss: u16, now: Instant) -> Syn {
        self.last_syn = Some(now);
        let first = !self.tried && !self.plain;
        let tfo = match self.fast_open {
            Some(server) if first => PATHS.offer(server, now).0,
            _ => Tfo::None,
        };
        // Whatever swallowed the first SYN, a plain one has the best chance.
        if tfo == Tfo::None {
            self.plain = true;
            return Syn::default();
        }
        self.tried = true;
        let mut payload = Vec::new();
        if let Some(room) = self.fast_open.and_then(|server| room(server, mss, now)) {
            while let Some(packet) = self.waiting.front()
                && payload.len() + framed_len(packet) <= room
            {
                payload.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                payload.extend_from_slice(packet);
                self.in_syn.extend(self.waiting.pop_front());
            }
        }
        self.syn_len = payload.len() as u32;
        Syn {
            tfo,
            payload: payload.into(),
        }
    }

    /// Whether the peer can acknowledge this much after the SYN.
    pub(crate) fn may_acknowledge(&self, bytes: u32) -> bool {
        bytes <= self.syn_len
    }

    /// The SYN-ACK acknowledges `bytes` after the SYN. Returns what has to be sent now.
    pub(crate) fn connected(
        &mut self,
        bytes: u32,
        tfo: Tfo,
        mss: u16,
        now: Instant,
    ) -> VecDeque<Bytes> {
        let taken = self.syn_len != 0 && bytes == self.syn_len;
        if let Some(server) = self.fast_open.filter(|_| self.tried) {
            if taken {
                PATHS.learn(server, Outcome::Taken, now);
            }
            match tfo {
                Tfo::Cookie(cookie) => PATHS.learn(server, Outcome::Cookie(cookie, mss), now),
                _ if taken => {}
                _ if self.plain => PATHS.learn(server, Outcome::Lost, now),
                _ => PATHS.learn(server, Outcome::Refused, now),
            }
        }
        if taken {
            self.in_syn.clear();
        }
        self.restart();
        std::mem::take(&mut self.waiting)
    }

    /// Start over. Nothing that waits is lost.
    pub(crate) fn restart(&mut self) {
        self.in_syn.append(&mut self.waiting);
        *self = Self {
            waiting: std::mem::take(&mut self.in_syn),
            ..Self::new(self.fast_open)
        };
    }

    /// The peer refused the SYN. The next one has another sequence number and is plain.
    pub(crate) fn refused(&mut self) {
        let (tried, last_syn, timer_retries) = (self.tried, self.last_syn, self.timer_retries);
        self.restart();
        self.tried = tried;
        self.plain = true;
        self.last_syn = last_syn;
        self.timer_retries = timer_retries;
    }

    /// When the unanswered SYN is due again, for a caller that has gone quiet.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        if self.waiting() == 0 || self.timer_retries >= SYN_TIMER_RETRIES {
            return None;
        }
        Some(self.last_syn? + SYN_RTO * (1 << self.timer_retries))
    }

    pub(crate) fn on_timer(&mut self, mss: u16, now: Instant) -> Syn {
        self.timer_retries += 1;
        self.syn(mss, now)
    }
}
