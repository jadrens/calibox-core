//! What a client does with a connection before the server has answered.
//!
//! Flows can open streams at once, all on the same connection. Some of their data also goes out
//! right behind the `CLIENT_HELLO`, in packets of its own. Someone who records those packets can
//! send them again, so it is only data that may arrive twice: datagrams, and streams that their
//! owner released with [`EarlyGate`](crate::mux::EarlyGate). All other data waits.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, mpsc};

use super::handshake::Attempt;
use super::types::ConnCommand;
use crate::arq::SentPacket;
use crate::carrier::PacketCarrier;
use crate::clock::Instant;
use crate::crypto::{BASE_HDR_LEN, DirectionKeys};
use crate::error::{AdtpError, Result};
use crate::mux::StreamMuxer;
use crate::wire::{FLAG_ACK_ELICITING, Frame, PacketType, seal_data_packet_into};

/// A usual initial window. More would be sent without knowing anything about the path.
const MAX_PACKETS: usize = 10;
/// How long a SYN waits for the data that it could carry. An application that speaks first does
/// so within a few milliseconds, and one that does not loses little.
const SYN_WAIT: Duration = Duration::from_millis(10);

struct EarlyPacket {
    packet: SentPacket,
    wire: Vec<u8>,
}

pub(super) struct Opening {
    cid: u32,
    allowed: bool,
    cmd_rx: mpsc::UnboundedReceiver<ConnCommand>,
    handles_gone: bool,
    closed: bool,
    mux: StreamMuxer,
    tx_notify: Arc<Notify>,
    datagrams: VecDeque<Bytes>,
    later: Vec<ConnCommand>,
    flight: Vec<EarlyPacket>,
    next_pn: u64,
}

/// The state that a driver takes over from [`Opening`].
pub(super) struct Opened {
    pub(super) mux: StreamMuxer,
    pub(super) tx_notify: Arc<Notify>,
    /// Early packets that the server takes. Lost ones are the business of the driver.
    pub(super) sent: Vec<SentPacket>,
    /// Frames of early packets that the server refused.
    pub(super) refused: Vec<Frame>,
    pub(super) datagrams: VecDeque<Bytes>,
    pub(super) next_pn: u64,
}

impl Opening {
    pub(super) fn new(
        cid: u32,
        allowed: bool,
        cmd_rx: mpsc::UnboundedReceiver<ConnCommand>,
        mux: StreamMuxer,
        tx_notify: Arc<Notify>,
    ) -> Self {
        Self {
            cid,
            allowed,
            cmd_rx,
            handles_gone: false,
            closed: false,
            mux,
            tx_notify,
            datagrams: VecDeque::new(),
            later: Vec::new(),
            flight: Vec::new(),
            // The CLIENT_HELLO has number 0 and the same key.
            next_pn: 1,
        }
    }

    pub(super) fn forbid_early_data(&mut self) {
        self.allowed = false;
    }

    fn command(&mut self, cmd: ConnCommand) {
        match cmd {
            ConnCommand::OpenStream { reply } => {
                let stream = if self.mux.local_stream_limit_reached() {
                    Err(AdtpError::StreamLimit)
                } else {
                    Ok(self.mux.open_stream())
                };
                let _ = reply.send(stream);
            }
            ConnCommand::SendDatagram(data) => self.datagrams.push_back(data),
            ConnCommand::Probe => {}
            ConnCommand::Close { .. } | ConnCommand::Abandon(_) => self.closed = true,
            other => self.later.push(other),
        }
    }

    /// Serve the flows until there may be something to send. Can be cancelled at any time.
    pub(super) async fn wait(&mut self) -> Result<()> {
        loop {
            if self.closed {
                return Err(AdtpError::Closed {
                    code: 0,
                    reason: "closed before the server answered".into(),
                });
            }
            tokio::select! {
                biased;
                cmd = self.cmd_rx.recv(), if !self.handles_gone => match cmd {
                    Some(cmd) => {
                        self.command(cmd);
                        if !self.datagrams.is_empty() {
                            return Ok(());
                        }
                    }
                    None => self.handles_gone = true,
                },
                () = self.tx_notify.notified() => return Ok(()),
            }
        }
    }

    /// Serve the flows while something else goes on.
    pub(super) async fn during<T>(&mut self, work: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                done = &mut work => return done,
                served = self.wait() => served?,
            }
        }
    }

    /// Prepare the first early packet for a SYN that has `room` for it and the `CLIENT_HELLO`,
    /// each with a prefix of two bytes. Waits a moment if there is no data yet.
    pub(super) async fn fill_syn(&mut self, attempt: &Attempt, room: usize) -> Result<()> {
        let keys = attempt.early_tx().cloned();
        let keys = keys.unwrap_or_else(DirectionKeys::none);
        let taken = attempt.pkt.len() + 2 + 2 + BASE_HDR_LEN + keys.suite.tag_len();
        let until = Instant::now() + SYN_WAIT;
        while self.allowed {
            let frames = self.next_frames(room.saturating_sub(taken));
            if !frames.is_empty() {
                let early = self.seal(frames, &keys)?;
                self.flight.push(early);
                break;
            }
            // The datagram is too large. Data of a stream does not end the wait: it may be the
            // header of a proxy protocol, with the ClientHello right behind it.
            if !self.datagrams.is_empty() {
                break;
            }
            match tokio::time::timeout_at(until, self.wait()).await {
                Ok(served) => served?,
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// Send what is allowed to go out early and was not sent yet.
    pub(super) async fn send(
        &mut self,
        attempt: &Attempt,
        carrier: &Arc<dyn PacketCarrier>,
        to: SocketAddr,
        packet_size: usize,
    ) -> Result<()> {
        while self.allowed && self.flight.len() < MAX_PACKETS {
            let keys = attempt
                .early_tx()
                .cloned()
                .unwrap_or_else(DirectionKeys::none);
            let budget = packet_size - keys.suite.tag_len();
            let frames = self.next_frames(budget);
            if frames.is_empty() {
                break;
            }
            let early = self.seal(frames, &keys)?;
            carrier.send_inner(to, &early.wire).await?;
            self.flight.push(early);
        }
        Ok(())
    }

    fn next_frames(&mut self, budget: usize) -> Vec<Frame> {
        const HEADER: usize = 16;
        let mut room = budget;
        let mut frames = Vec::new();
        while let Some(data) = self.datagrams.front()
            && data.len() + HEADER <= room
        {
            room -= data.len() + HEADER;
            let data = self.datagrams.pop_front().unwrap();
            frames.push(Frame::Datagram { data });
        }
        while room > 2 * HEADER
            && let Some(frame) = self.mux.pop_early_frame(room - HEADER)
        {
            if let Frame::Stream { data, .. } = &frame {
                room -= data.len() + HEADER;
            }
            frames.push(frame);
        }
        frames
    }

    fn seal(&mut self, frames: Vec<Frame>, keys: &DirectionKeys) -> Result<EarlyPacket> {
        let mut plain = Vec::new();
        for frame in &frames {
            frame.encode(&mut plain);
        }
        let pn = self.next_pn;
        self.next_pn += 1;
        let mut wire = Vec::new();
        seal_data_packet_into(
            PacketType::EarlyData,
            keys,
            self.cid,
            pn,
            FLAG_ACK_ELICITING,
            &plain,
            &mut wire,
        )?;
        Ok(EarlyPacket {
            packet: SentPacket {
                pn,
                sent_at: Instant::now(),
                bytes: wire.len(),
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                stripe: None,
                frames,
            },
            wire,
        })
    }

    /// The `CLIENT_HELLO` and all early packets behind it.
    pub(super) fn flight<'a>(&'a self, attempt: &'a Attempt) -> Vec<&'a [u8]> {
        std::iter::once(&attempt.pkt[..])
            .chain(self.flight.iter().map(|early| &early.wire[..]))
            .collect()
    }

    /// A new `CLIENT_HELLO` has new keys.
    pub(super) fn rekey(&mut self, attempt: &Attempt) -> Result<()> {
        let keys = attempt
            .early_tx()
            .cloned()
            .unwrap_or_else(DirectionKeys::none);
        for early in std::mem::take(&mut self.flight) {
            let early = self.seal(early.packet.frames, &keys)?;
            self.flight.push(early);
        }
        Ok(())
    }

    /// The server answered. `accepted` tells whether it takes the early packets.
    pub(super) fn finish(
        self,
        accepted: bool,
    ) -> (
        Opened,
        mpsc::UnboundedReceiver<ConnCommand>,
        Vec<ConnCommand>,
    ) {
        let (mut sent, mut refused) = (Vec::new(), Vec::new());
        for early in self.flight {
            if accepted {
                sent.push(early.packet);
            } else {
                refused.extend(early.packet.frames);
            }
        }
        let opened = Opened {
            mux: self.mux,
            tx_notify: self.tx_notify,
            sent,
            refused,
            datagrams: self.datagrams,
            next_pn: self.next_pn,
        };
        (opened, self.cmd_rx, self.later)
    }

    pub(super) fn fail(mut self, reason: &'static str) {
        self.mux.close_all(reason);
    }
}
