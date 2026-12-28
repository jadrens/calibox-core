//! TCP connections whose packets go through the tunnel of an outbound as the system sent them, so
//! the target sees the TCP of this system and not the one of a stack in between.
use super::{Dispatcher, Endpoints, is_unicast_pair, packet_builder};
use crate::{
    nat::{self, TCP},
    passage::{IDLE, Passage},
};
use calibox_transport::{Deliver, Flow, Path};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::{Instant, Interval, MissedTickBehavior, interval, timeout},
};

/// Connections that wait for the rules or the tunnel. More of them go to the stack.
const MAX_ASKING: usize = 1024;
/// After this time, the stack gets the connection.
const ASKING: Duration = Duration::from_secs(10);
/// Packets that wait for the device.
const QUEUE: usize = 1024;
/// How often to look for connections that were closed.
const TICK: Duration = Duration::from_secs(1);
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

/// What the device or the stack has to do.
pub(super) enum Event {
    Write(Vec<u8>),
    /// Not for a tunnel, so the stack gets the packet that opens the connection.
    Stack(Vec<u8>),
}

struct Known {
    /// The number of the packet that opened the connection.
    syn: u32,
    since: Instant,
    state: State,
}

enum State {
    Asking,
    Open {
        passage: Arc<Passage>,
        reset: Reset,
        _slot: OwnedSemaphorePermit,
    },
    Stack,
    Closed,
}

struct Decision {
    ends: Endpoints,
    syn: u32,
    packet: Vec<u8>,
    way: Option<(Arc<Passage>, OwnedSemaphorePermit)>,
}

pub(super) struct Passing {
    dispatcher: Arc<Dispatcher>,
    known: HashMap<Endpoints, Known>,
    asking: JoinSet<Decision>,
    sender: mpsc::Sender<Vec<u8>>,
    packets: mpsc::Receiver<Vec<u8>>,
    tick: Interval,
}

/// Closes the connection of the client in a way that its system accepts.
#[derive(Clone, Copy)]
struct Reset {
    number: u32,
    confirms: Option<u32>,
}

impl Reset {
    /// As an answer to a packet of the client (RFC 9293, 3.10.7.1).
    fn answer(tcp: &[u8; 20], len: usize) -> Self {
        let number =
            |at: usize| u32::from_be_bytes([tcp[at], tcp[at + 1], tcp[at + 2], tcp[at + 3]]);
        let flags = tcp[13];
        if flags & ACK != 0 {
            return Self {
                number: number(8),
                confirms: None,
            };
        }
        let data = len.saturating_sub(usize::from(tcp[12] >> 4) * 4) as u32;
        let marks = u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        Self {
            number: 0,
            confirms: Some(number(4).wrapping_add(data).wrapping_add(marks)),
        }
    }

    fn packet(self, ends: Endpoints) -> Option<Vec<u8>> {
        let (from, to) = (ends.target, ends.source);
        let ip = packet_builder(from, to).ok()?;
        let mut tcp = ip.tcp(from.port(), to.port(), self.number, 0).rst();
        if let Some(number) = self.confirms {
            tcp = tcp.ack(number);
        }
        let mut packet = Vec::with_capacity(tcp.size(0));
        tcp.write(&mut packet, &[]).ok()?;
        Some(packet)
    }
}

/// The length after the IP headers, without what may follow the packet.
fn payload_len(packet: &[u8], start: usize) -> usize {
    let len = |at: usize| usize::from(u16::from_be_bytes([packet[at], packet[at + 1]]));
    let end = if packet[0] >> 4 == 4 {
        len(2)
    } else {
        40 + len(4)
    };
    end.min(packet.len()).saturating_sub(start)
}

impl Passing {
    pub(super) fn new(dispatcher: Arc<Dispatcher>) -> Self {
        let (sender, packets) = mpsc::channel(QUEUE);
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            dispatcher,
            known: HashMap::new(),
            asking: JoinSet::new(),
            sender,
            packets,
            tick,
        }
    }

    /// Returns `false` if the packet, which is not a fragment, is for the stack.
    pub(super) fn take(&mut self, packet: &[u8]) -> bool {
        if !self.dispatcher.passes {
            return false;
        }
        let Some((TCP, start)) = nat::transport(packet) else {
            return false;
        };
        let Some(tcp) = packet.get(start..).and_then(|tcp| tcp.first_chunk::<20>()) else {
            return false;
        };
        let opens = tcp[13] & (SYN | ACK | RST) == SYN;
        if !opens && self.known.is_empty() {
            return false;
        }
        let Some((source, target)) = nat::tcp_ends(packet) else {
            return false;
        };
        let ends = Endpoints { source, target };
        let number = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let Some(known) = (self.known.get_mut(&ends)).filter(|known| !opens || known.syn == number)
        else {
            return opens && self.ask(ends, number, packet);
        };
        let answer = Reset::answer(tcp, payload_len(packet, start));
        match &mut known.state {
            // The packet that opens the connection is already there.
            State::Asking => return true,
            State::Stack => return false,
            State::Open { passage, reset, .. } => {
                *reset = answer;
                if passage.send(packet) {
                    return true;
                }
                known.state = State::Closed;
                known.since = Instant::now();
            }
            State::Closed => {}
        }
        if tcp[13] & RST == 0
            && let Some(reset) = answer.packet(ends)
        {
            let _ = self.sender.try_send(reset);
        }
        true
    }

    fn ask(&mut self, ends: Endpoints, syn: u32, packet: &[u8]) -> bool {
        // A new connection from the same port.
        self.known.remove(&ends);
        let dispatcher = &self.dispatcher;
        if !dispatcher.handler.has_tunnels()
            || self.asking.len() >= MAX_ASKING
            || !is_unicast_pair(ends.source.ip(), ends.target.ip())
        {
            return false;
        }
        // The stack reports that there are too many.
        let Ok(slot) = dispatcher.tcp_slots.clone().try_acquire_owned() else {
            return false;
        };
        let dscp = match packet[0] >> 4 {
            4 => packet[1] >> 2,
            _ => (packet[0] << 4 | packet[1] >> 4) >> 2,
        };
        let flow = dispatcher.flow(ends.source, ends.target, Some(dscp));
        let (dispatcher, sender) = (dispatcher.clone(), self.sender.clone());
        let deliver: Deliver = Arc::new(move |packet| drop(sender.try_send(packet)));
        let packet = packet.to_vec();
        self.asking.spawn(async move {
            let opened = timeout(ASKING, open(&dispatcher, flow, deliver)).await;
            Decision {
                ends,
                syn,
                packet,
                way: opened.ok().flatten().map(|passage| (passage, slot)),
            }
        });
        self.set(ends, syn, State::Asking);
        true
    }

    fn set(&mut self, ends: Endpoints, syn: u32, state: State) {
        let since = Instant::now();
        self.known.insert(ends, Known { syn, since, state });
    }

    /// Can be cancelled without losing anything.
    pub(super) async fn next(&mut self) -> Event {
        loop {
            tokio::select! {
                Some(packet) = self.packets.recv() => return Event::Write(packet),
                Some(decision) = self.asking.join_next() => match decision {
                    Ok(decision) => {
                        if let Some(packet) = self.decided(decision) {
                            return Event::Stack(packet);
                        }
                    }
                    Err(error) => tracing::warn!(%error, "TUN routing task panicked"),
                },
                _ = self.tick.tick(), if !self.known.is_empty() => self.sweep(),
            }
        }
    }

    /// Returns the packet if it is for the stack.
    fn decided(&mut self, decision: Decision) -> Option<Vec<u8>> {
        let Decision {
            ends,
            syn,
            packet,
            way,
        } = decision;
        // The client may have opened another connection from the same port since.
        (self.known.get(&ends))
            .filter(|known| known.syn == syn && matches!(known.state, State::Asking))?;
        let Some((passage, slot)) = way else {
            self.set(ends, syn, State::Stack);
            return Some(packet);
        };
        let state = State::Open {
            passage,
            reset: Reset {
                number: 0,
                confirms: Some(syn.wrapping_add(1)),
            },
            _slot: slot,
        };
        self.set(ends, syn, state);
        self.take(&packet);
        None
    }

    fn sweep(&mut self) {
        let now = Instant::now();
        self.known.retain(|ends, known| {
            if let State::Open { passage, reset, .. } = &known.state {
                if passage.is_over() {
                    // Otherwise the client has closed it, or it was silent for hours.
                    if !passage.is_expired()
                        && let Some(reset) = reset.packet(*ends)
                    {
                        let _ = self.sender.try_send(reset);
                    }
                    known.state = State::Closed;
                    known.since = now;
                }
                return true;
            }
            now - known.since < IDLE
        });
    }
}

/// `None` if the stack has to turn the packets into a connection.
async fn open(dispatcher: &Dispatcher, flow: Flow, deliver: Deliver) -> Option<Arc<Passage>> {
    let handler = &dispatcher.handler;
    if handler.path(&flow, "tcp").await != Path::Tunnel {
        return None;
    }
    let opened = Passage::connect(&**handler, flow, deliver).await;
    opened
        .inspect_err(|error| tracing::debug!(%error, "no tunnel for a TUN connection"))
        .ok()
        .flatten()
}
