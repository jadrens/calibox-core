//! Fake-TCP as all `adtp-ftcp-*` carriers speak it.
//!
//! The state machine, the segment format and the timers are here and depend on no platform. A
//! carrier only moves segments between this and the network.

mod dial;
mod fastopen;
pub(crate) mod flow;
pub(crate) mod segment;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use bytes::Bytes;
use tokio::sync::Notify;

use fastopen::Cookies;
pub(crate) use fastopen::forget_losses;
#[cfg(target_os = "linux")]
pub(crate) use fastopen::{Tfo, parse_options};
use flow::{Endpoint, Flow, Outgoing, Peers, Role, Segment, Verdict};
use segment::Header;

/// Every Fake-TCP flow of one carrier.
pub(crate) struct Stack {
    pub(crate) endpoint: Endpoint,
    fast_open: bool,
    peers: Mutex<Peers>,
    /// Wakes the receive loop, which owns the SYN timer, when a handshake starts.
    dialing: Notify,
}

/// What a received segment calls for.
#[derive(Default)]
pub(crate) struct Reaction {
    /// Segments to send now, each with its inner packet.
    pub(crate) segments: Vec<(Header, Bytes)>,
    /// Whether the payload goes up afterwards.
    pub(crate) deliver: bool,
}

impl Stack {
    pub(crate) fn new(endpoint: Endpoint, fast_open: bool) -> Self {
        let now = Instant::now();
        let cookies = (fast_open && endpoint.role == Role::Server).then(|| Cookies::new(now));
        Self {
            endpoint,
            fast_open,
            peers: Mutex::new(Peers::new(cookies, now)),
            dialing: Notify::new(),
        }
    }

    pub(crate) fn peers(&self) -> MutexGuard<'_, Peers> {
        self.peers.lock().unwrap()
    }

    /// A new client flow.
    pub(crate) fn dial(&self, local_ip: IpAddr, dst: SocketAddr, now: Instant) -> Flow {
        Flow::client(local_ip, self.fast_open.then_some(dst), now)
    }

    /// Bytes for packets, each with a prefix of two bytes, that the SYN to `dst` can carry.
    pub(crate) fn syn_room(&self, dst: SocketAddr) -> Option<usize> {
        let known = self.endpoint.role == Role::Server
            || self.peers().get(&dst).is_some_and(|f| f.is_established());
        if !self.fast_open || known {
            return None;
        }
        dial::room(dst, self.endpoint.mss(dst), Instant::now())
    }

    /// Account for packets to `dst`, see [`Flow::send`]. Without a flow a client opens one from `local_ip`; a server has to hear from the peer first.
    pub(crate) fn send(&self, local_ip: IpAddr, dst: SocketAddr, packets: &[&[u8]]) -> Outgoing {
        let now = Instant::now();
        let mut peers = self.peers();
        if self.endpoint.role == Role::Client && peers.get(&dst).is_none() {
            peers.insert_trusted(dst, self.dial(local_ip, dst, now));
        }
        match peers.get(&dst) {
            Some(flow) => self.send_on(flow, dst, packets, now),
            None => Outgoing::Queued,
        }
    }

    pub(crate) fn send_on(
        &self,
        flow: &mut Flow,
        dst: SocketAddr,
        packets: &[&[u8]],
        now: Instant,
    ) -> Outgoing {
        let outgoing = flow.send(&self.endpoint, dst, packets, now);
        if matches!(outgoing, Outgoing::Syn(..)) {
            self.dialing.notify_one();
        }
        outgoing
    }

    /// Run one received segment through the state machine.
    pub(crate) fn on_segment(&self, seg: &Segment) -> Reaction {
        let now = Instant::now();
        let ep = &self.endpoint;
        let mut peers = self.peers();
        let verdict = peers.on_segment(ep, seg, now);
        let mut reaction = Reaction {
            deliver: matches!(
                verdict,
                Verdict::Deliver { .. } | Verdict::SynAck { deliver: true, .. }
            ),
            ..Default::default()
        };
        match verdict {
            Verdict::Drop | Verdict::Deliver { ack: false } => {}
            Verdict::SynAck { header, .. } => reaction.segments.push((header, Bytes::new())),
            Verdict::Deliver { ack: true } | Verdict::BareAck => {
                if let Some(flow) = peers.get(&seg.peer) {
                    let h = flow.bare_ack(ep, seg.peer);
                    reaction.segments.push((h, Bytes::new()));
                }
            }
            Verdict::Connected(waiting) => {
                if let Some(flow) = peers.get(&seg.peer) {
                    // The queued CLIENT_HELLO rides on the ACK that completes the handshake.
                    for packet in waiting {
                        let h = flow.data(ep, seg.peer, packet.len(), true, now);
                        reaction.segments.push((h, packet));
                    }
                    if reaction.segments.is_empty() {
                        let h = flow.bare_ack(ep, seg.peer);
                        reaction.segments.push((h, Bytes::new()));
                    }
                }
            }
        }
        reaction
    }

    /// Wait until unanswered SYNs have to be repeated. Can be cancelled at any time.
    pub(crate) async fn due_syns(&self) -> Vec<(Header, Bytes)> {
        loop {
            let deadline = match self.endpoint.role {
                Role::Client => self.peers().syn_deadline(),
                Role::Server => None,
            };
            let timer = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.dialing.notified() => {}
                () = timer => {
                    let due = self.peers().due_syns(&self.endpoint, Instant::now());
                    if !due.is_empty() {
                        return due;
                    }
                }
            }
        }
    }
}
