//! Fake-TCP as all `adtp-ftcp-*` carriers speak it.
//!
//! The state machine, the segment format and the timers are here and depend on no platform. A
//! carrier only moves segments between this and the network.

pub(crate) mod flow;
pub(crate) mod segment;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use bytes::Bytes;
use tokio::sync::Notify;

use flow::{Endpoint, Flow, Outgoing, Peers, Role, Segment, Verdict};
use segment::Header;

/// Every Fake-TCP flow of one carrier.
pub(crate) struct Stack {
    pub(crate) endpoint: Endpoint,
    peers: Mutex<Peers>,
    /// Wakes the receive loop, which owns the SYN timer, when a handshake starts.
    dialing: Notify,
}

/// What a received segment calls for.
#[derive(Default)]
pub(crate) struct Reaction {
    /// Segments to send, each with its inner packet.
    pub(crate) segments: Vec<(Header, Bytes)>,
    /// Whether the payload goes up.
    pub(crate) deliver: bool,
}

impl Stack {
    pub(crate) fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            peers: Mutex::new(Peers::new(Instant::now())),
            dialing: Notify::new(),
        }
    }

    pub(crate) fn peers(&self) -> MutexGuard<'_, Peers> {
        self.peers.lock().unwrap()
    }

    /// Account for a packet to `dst`. Without a flow a client opens one from `local_ip`; a
    /// server has to hear from the peer first.
    pub(crate) fn send(&self, local_ip: IpAddr, dst: SocketAddr, packet: &[u8]) -> Outgoing {
        let now = Instant::now();
        let mut peers = self.peers();
        if self.endpoint.role == Role::Client && peers.get(&dst).is_none() {
            peers.insert_trusted(dst, Flow::client(local_ip, now));
        }
        match peers.get(&dst) {
            Some(flow) => self.send_on(flow, dst, packet, now),
            None => Outgoing::Queued,
        }
    }

    pub(crate) fn send_on(
        &self,
        flow: &mut Flow,
        dst: SocketAddr,
        packet: &[u8],
        now: Instant,
    ) -> Outgoing {
        let outgoing = flow.send(&self.endpoint, dst, packet, now);
        if matches!(outgoing, Outgoing::Syn(_)) {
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
            deliver: matches!(verdict, Verdict::Deliver { .. }),
            ..Default::default()
        };
        match verdict {
            Verdict::Drop | Verdict::Deliver { ack: false } => {}
            Verdict::SynAck(h) => reaction.segments.push((h, Bytes::new())),
            Verdict::Deliver { ack: true } | Verdict::BareAck => {
                if let Some(flow) = peers.get(&seg.peer) {
                    let h = flow.bare_ack(ep, seg.peer);
                    reaction.segments.push((h, Bytes::new()));
                }
            }
            Verdict::Connected => {
                if let Some(flow) = peers.get(&seg.peer) {
                    // The queued CLIENT_HELLO rides on the ACK that completes the handshake.
                    for packet in flow.take_pending() {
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
    pub(crate) async fn due_syns(&self) -> Vec<Header> {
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
