//! Fake-TCP as every `ftcp-mode` speaks it.
//!
//! Everything but the way to the network is here and depends on no platform: the state machine, the
//! segment format, the timers, and the carrier on top of them. Each `ftcp-mode` is a
//! [`device::Device`], which only moves segments.

pub(crate) mod carrier;
pub(crate) mod device;
pub(crate) mod dial;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod envelope;
pub(crate) mod fastopen;
pub(crate) mod flow;
mod plain;
pub(crate) mod segment;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::Notify;

use fastopen::Cookies;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use fastopen::Tfo;
pub(crate) use fastopen::forget_losses;
use flow::{Endpoint, Flow, Outgoing, Peers, Role, Segment, Verdict};
use segment::Header;

/// How often a sending client checks that its source address is still the right one.
pub(crate) const ROUTE_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// IPv4 addresses as such, and IPv6 ones without flow information.
pub(crate) fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(ip.into(), a.port()),
            None => std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, a.scope_id()).into(),
        },
        v4 => v4,
    }
}

#[cfg(unix)]
const EMSGSIZE: i32 = libc::EMSGSIZE;
/// `WSAEMSGSIZE`
#[cfg(not(unix))]
const EMSGSIZE: i32 = 10040;

/// The error of a packet that is larger than the MTU.
pub(crate) fn too_big() -> io::Error {
    io::Error::from_raw_os_error(EMSGSIZE)
}

pub(crate) fn is_too_big(error: &io::Error) -> bool {
    error.raw_os_error() == Some(EMSGSIZE)
}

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

    /// The flow to `dst`. A client creates it and follows changes of its source address, which
    /// `source_to` looks up; a server has none until the peer has been heard from.
    pub(crate) fn flow<'a>(
        &self,
        peers: &'a mut Peers,
        dst: SocketAddr,
        now: Instant,
        source_to: impl FnOnce(SocketAddr) -> io::Result<IpAddr>,
    ) -> io::Result<Option<&'a mut Flow>> {
        if self.endpoint.role == Role::Server {
            return Ok(peers.get(&dst));
        }
        let due = peers
            .get(&dst)
            .is_none_or(|f| now.saturating_duration_since(f.route_checked) >= ROUTE_CHECK_INTERVAL);
        if due {
            let ip = source_to(dst)?;
            if peers.get(&dst).is_none() {
                peers.insert_trusted(dst, self.dial(ip, dst, now));
            }
            if let Some(flow) = peers.get(&dst) {
                flow.route_checked = now;
                if flow.local_ip != ip {
                    // A new address is a new 4-tuple: middleboxes there want a handshake.
                    tracing::debug!(old = %flow.local_ip, new = %ip, "Fake-TCP source changed");
                    flow.local_ip = ip;
                    flow.restart();
                }
            }
        }
        Ok(peers.get(&dst))
    }

    /// The source address of `dst` may be gone: look again before the next packet.
    pub(crate) fn recheck_route(&self, dst: SocketAddr, now: Instant) {
        if let Some(past) = now.checked_sub(ROUTE_CHECK_INTERVAL)
            && let Some(flow) = self.peers().get(&dst)
        {
            flow.route_checked = past;
        }
    }

    /// Account for packets to `dst`, see [`Flow::send`] and [`Stack::flow`].
    pub(crate) fn send(
        &self,
        dst: SocketAddr,
        packets: &[&[u8]],
        source_to: impl FnOnce(SocketAddr) -> io::Result<IpAddr>,
    ) -> io::Result<Outgoing> {
        let now = Instant::now();
        let mut peers = self.peers();
        let Some(flow) = self.flow(&mut peers, dst, now, source_to)? else {
            // Reset or evicted; the peer's next segment brings the flow back.
            return Ok(Outgoing::Queued);
        };
        let outgoing = flow.send(&self.endpoint, dst, packets, now);
        if matches!(outgoing, Outgoing::Syn(..)) {
            self.dialing.notify_one();
        }
        Ok(outgoing)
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
