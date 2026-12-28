//! Flows whose packets stay as they are on their way through this program.
use crate::nat::{self, TCP};
use anyhow::Result;
use calibox_transport::{Deliver, Flow, Handler, PacketCount, PacketFlow};
use parking_lot::Mutex;
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// The rules are asked again for a flow that was silent for so long.
pub const IDLE: Duration = Duration::from_secs(120);
/// A connection that passes through a tunnel may be silent for so long, as RFC 5382 asks.
const SILENT: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);
/// The same, once one side has closed it.
const CLOSING: Duration = Duration::from_secs(4 * 60);
/// The same, once both sides have closed it, or one has reset it.
const CLOSED: Duration = Duration::from_secs(10);
pub(crate) const SWEEP: Duration = Duration::from_secs(10);
const FIN: u8 = 1;
const RST: u8 = 4;

enum Passing {
    /// With the packet that opens the connection.
    Opening(Vec<u8>),
    Open(Box<dyn PacketFlow>),
    Counted(Box<dyn PacketCount>),
    /// Silent for too long.
    Expired,
    Closed,
}

struct Life {
    /// When the connection is forgotten.
    ends: Instant,
    limit: Duration,
    /// Whether the client and the target have closed their side.
    finished: [bool; 2],
}

/// A flow whose packets stay as they are: they go through the tunnel of an outbound, or the
/// kernel forwards them and they are only counted.
pub struct Passage {
    passing: Mutex<Passing>,
    life: Mutex<Life>,
}

impl Passage {
    fn new(passing: Passing, limit: Duration) -> Arc<Self> {
        Arc::new(Self {
            passing: Mutex::new(passing),
            life: Mutex::new(Life {
                ends: Instant::now() + limit,
                limit,
                finished: [false; 2],
            }),
        })
    }

    pub fn count(count: Box<dyn PacketCount>, protocol: u8) -> Arc<Self> {
        let limit = if protocol == TCP { SILENT } else { IDLE };
        let passage = Self::new(Passing::Counted(count), limit);
        tokio::spawn(Self::expire(Arc::downgrade(&passage)));
        passage
    }

    async fn expire(passage: Weak<Self>) {
        loop {
            tokio::time::sleep(SWEEP).await;
            let Some(passage) = passage.upgrade() else {
                return;
            };
            if passage.is_over() {
                return;
            }
            if passage.life.lock().ends < Instant::now() {
                *passage.passing.lock() = Passing::Expired;
                return;
            }
        }
    }

    /// Notices the packets that come back.
    fn observe(self: &Arc<Self>, deliver: Deliver) -> Deliver {
        let seen = Arc::downgrade(self);
        Arc::new(move |packet: Vec<u8>| {
            if let Some(passage) = seen.upgrade() {
                passage.saw(&packet, 1);
                deliver(packet);
            }
        })
    }

    /// Opens the way in the background. `syn` is sent once it is open.
    pub fn open(
        handler: Arc<dyn Handler>,
        flow: Flow,
        syn: Vec<u8>,
        deliver: Deliver,
    ) -> Arc<Self> {
        let passage = Self::new(Passing::Opening(syn), SILENT);
        let deliver = passage.observe(deliver);
        let weak = Arc::downgrade(&passage);
        tokio::spawn(async move {
            let opened = handler.open_packets(flow, deliver).await;
            let Some(passage) = weak.upgrade() else {
                return;
            };
            let next = match opened {
                Ok(Some(flow)) => Passing::Open(flow),
                // The client sends its packet again, and then the stack answers.
                Ok(None) => Passing::Closed,
                Err(error) => {
                    tracing::debug!(%error, "no tunnel for a connection");
                    Passing::Closed
                }
            };
            let before = std::mem::replace(&mut *passage.passing.lock(), next);
            if let Passing::Opening(syn) = before {
                passage.send(&syn);
            }
            drop(passage);
            Self::expire(weak).await;
        });
        passage
    }

    /// Returns once the way is open, or `None` if the connection cannot stay as it is.
    pub async fn connect(
        handler: &dyn Handler,
        flow: Flow,
        deliver: Deliver,
    ) -> Result<Option<Arc<Self>>> {
        let passage = Self::new(Passing::Opening(Vec::new()), SILENT);
        let deliver = passage.observe(deliver);
        let Some(flow) = handler.open_packets(flow, deliver).await? else {
            return Ok(None);
        };
        *passage.passing.lock() = Passing::Open(flow);
        tokio::spawn(Self::expire(Arc::downgrade(&passage)));
        Ok(Some(passage))
    }

    fn saw(&self, packet: &[u8], side: usize) {
        let mut life = self.life.lock();
        if let Some((TCP, start)) = nat::transport(packet)
            && let Some(flags) = packet.get(start + 13)
        {
            life.finished[side] |= flags & FIN != 0;
            if flags & RST != 0 || life.finished == [true; 2] {
                life.limit = CLOSED;
            } else if flags & FIN != 0 {
                life.limit = CLOSING.min(life.limit);
            }
        }
        life.ends = Instant::now() + life.limit;
    }

    /// Returns `false` if the connection is gone.
    pub fn send(&self, packet: &[u8]) -> bool {
        let mut passing = self.passing.lock();
        match &*passing {
            Passing::Opening(_) => true,
            Passing::Open(flow) => {
                self.saw(packet, 0);
                let sent = flow.send(packet.to_vec());
                if !sent {
                    *passing = Passing::Closed;
                }
                sent
            }
            Passing::Counted(count) => {
                self.saw(packet, 0);
                let goes_on = count.upload(packet.len());
                if !goes_on {
                    *passing = Passing::Closed;
                }
                goes_on
            }
            Passing::Expired | Passing::Closed => false,
        }
    }

    /// Counts a packet from the kernel. Returns `false` if the flow was closed.
    pub fn received(&self, packet: &[u8]) -> bool {
        let mut passing = self.passing.lock();
        if let Passing::Counted(count) = &*passing {
            self.saw(packet, 1);
            if !count.download(packet.len()) {
                *passing = Passing::Closed;
            }
        }
        !matches!(*passing, Passing::Closed)
    }

    pub fn is_over(&self) -> bool {
        let mut passing = self.passing.lock();
        if matches!(&*passing, Passing::Open(flow) if flow.is_closed()) {
            *passing = Passing::Closed;
        }
        matches!(*passing, Passing::Expired | Passing::Closed)
    }

    pub(crate) fn is_expired(&self) -> bool {
        matches!(*self.passing.lock(), Passing::Expired)
    }

    /// Whether the rules have to be asked again for the flow. A TCP connection that was closed on
    /// purpose stays closed.
    pub fn is_forgotten(&self, protocol: u8) -> bool {
        match *self.passing.lock() {
            Passing::Expired => true,
            Passing::Closed => protocol != TCP,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forgets_closed_connections_sooner() {
        let passage = Passage::new(Passing::Closed, SILENT);
        for (side, flags, limit) in [
            (0, 16, SILENT),
            (0, FIN, CLOSING),
            (0, 16, CLOSING),
            (1, FIN, CLOSED),
            (0, 16, CLOSED),
        ] {
            let mut packet = vec![0; 40];
            (packet[0], packet[9], packet[33]) = (0x45, TCP, flags);
            passage.saw(&packet, side);
            assert_eq!(passage.life.lock().limit, limit);
        }
        let passage = Passage::new(Passing::Closed, SILENT);
        let mut packet = vec![0; 40];
        (packet[0], packet[9], packet[33]) = (0x45, TCP, RST);
        passage.saw(&packet, 1);
        assert_eq!(passage.life.lock().limit, CLOSED);
    }
}
