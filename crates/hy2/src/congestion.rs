// Adapted from aimalygin/xray-rust. SPDX-License-Identifier: MPL-2.0
// See THIRD-PARTY.md and LICENSE-MPL-2.0 in the calibox-hy2 package.
mod bbr;

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;

pub(crate) use bbr::BbrProfile;
use bbr::{AckedPacket, BbrSender, LostPacket, Time, UDP_INITIAL_PACKET_SIZE};

/// How far quic-go's clock is from zero when a controller is built: its
/// monotonic time starts an hour in the past, and zero means unset.
const QUIC_GO_CLOCK_START: Time = 3_600 * 1_000_000_000;

/// Xray's BBR sender ([`bbr::BbrSender`]) driven by quinn's callbacks.
///
/// quic-go hands its controller the bytes in flight after counting a sent
/// packet, every packet including ACK-only ones, and one
/// `OnCongestionEventEx` per ACK frame or loss timeout with the packets it
/// acknowledged and lost. quinn reports the same through
/// `on_sent_with_in_flight` (before counting), `on_sent_not_ack_eliciting`,
/// `on_ack_with_token` and `on_packet_lost_with_token`, closed by
/// `on_congestion_event_end`. A sent packet's delivery token is a monotonic
/// connection-wide packet number assigned across all QUIC packet number spaces,
/// so the sender never sees space-local packet number resets or collisions.
#[derive(Debug, Clone)]
pub(crate) struct XrayBbr {
    sender: BbrSender,
    epoch: Instant,
    /// quinn's datagram size, which turns quic-go's window rule into quinn's.
    mtu: u64,
    /// Monotonically increasing synthetic packet number across all QUIC spaces.
    next_packet_number: u64,
    acked: Vec<AckedPacket>,
    lost: Vec<LostPacket>,
}

impl XrayBbr {
    /// A sender seeded like Xray's `UseBBR`: with the smaller of QUIC's
    /// initial datagram size and the 1,280 bytes it assumes for UDP.
    pub(crate) fn new(
        profile: BbrProfile,
        now: Instant,
        initial_mtu: u16,
        mtu: u16,
        initial_cwnd_packets: Option<i64>,
    ) -> Self {
        let seed = i64::from(initial_mtu).min(UDP_INITIAL_PACKET_SIZE);
        Self {
            sender: BbrSender::new(QUIC_GO_CLOCK_START, seed, profile, initial_cwnd_packets),
            epoch: now,
            mtu: u64::from(mtu),
            next_packet_number: 1,
            acked: Vec::new(),
            lost: Vec::new(),
        }
    }

    fn next_packet_number(&mut self) -> u64 {
        let token = self.next_packet_number;
        self.next_packet_number = self.next_packet_number.saturating_add(1);
        token
    }

    fn time(&self, now: Instant) -> Time {
        let elapsed = now.saturating_duration_since(self.epoch).as_nanos();
        QUIC_GO_CLOCK_START.saturating_add(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }

    fn record_ack(&mut self, bytes: u64, token: u64) {
        self.acked.push(AckedPacket {
            packet_number: signed(token),
            bytes_acked: signed(bytes),
        });
    }
}

/// quinn counts bytes and packet numbers as `u64`, quic-go as `int64`.
fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl Controller for XrayBbr {
    fn on_sent_with_in_flight(
        &mut self,
        now: Instant,
        bytes: u64,
        _last_packet_number: u64,
        in_flight: u64,
        _app_limited: bool,
    ) -> u64 {
        let token = self.next_packet_number();
        self.sender.on_packet_sent(
            self.time(now),
            signed(in_flight),
            signed(token),
            signed(bytes),
            true,
        );
        token
    }

    fn on_sent_not_ack_eliciting(
        &mut self,
        now: Instant,
        bytes: u64,
        _packet_number: u64,
        in_flight: u64,
    ) {
        let token = self.next_packet_number();
        self.sender.on_packet_sent(
            self.time(now),
            signed(in_flight),
            signed(token),
            signed(bytes),
            false,
        );
    }

    fn on_ack_with_token(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
        token: u64,
    ) {
        self.record_ack(bytes, token);
    }

    fn on_rtt_sample(&mut self, _now: Instant, rtt: Duration, _app_limited: bool) {
        self.sender
            .on_rtt_sample(i64::try_from(rtt.as_nanos()).unwrap_or(i64::MAX));
    }

    fn on_packet_lost_with_token(&mut self, _now: Instant, bytes: u64, token: u64) {
        self.lost.push(LostPacket {
            packet_number: signed(token),
            bytes_lost: signed(bytes),
        });
    }

    /// A lost MTU probe is left out of the event. quic-go lists it for the
    /// sender, which then enters recovery as for any loss; a probe larger
    /// than the path carries is lost by design and says nothing of
    /// congestion (RFC 9000, section 14.4). Remove the probe's record from
    /// the sampler so it does not linger in the packet-number queue.
    fn on_mtu_probe_lost_with_token(&mut self, _now: Instant, _bytes: u64, token: u64) {
        self.sender.on_mtu_probe_lost(signed(token));
    }

    fn on_congestion_event_end(&mut self, now: Instant, prior_in_flight: u64) {
        if self.acked.is_empty() && self.lost.is_empty() {
            return;
        }
        // quic-go lists both in packet-number order.
        self.acked.sort_by_key(|packet| packet.packet_number);
        self.lost.sort_by_key(|packet| packet.packet_number);
        let time = self.time(now);
        self.sender
            .on_congestion_event(signed(prior_in_flight), time, &self.acked, &self.lost);
        self.acked.clear();
        self.lost.clear();
    }

    /// The sender reacts to the losses of the whole event, in
    /// `on_congestion_event_end`; like quic-go's BBR it ignores persistent
    /// congestion and ECN.
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.sender.set_max_datagram_size(i64::from(new_mtu));
    }

    /// quic-go sends while the bytes in flight are below the window; quinn
    /// sends a packet while the flight plus that packet stays below it.
    fn window(&self) -> u64 {
        u64::try_from(self.sender.congestion_window())
            .unwrap_or(0)
            .saturating_add(self.mtu)
    }

    fn pacing_rate(&self) -> Option<u64> {
        u64::try_from(self.sender.bandwidth_for_pacer()).ok()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug)]
pub(crate) struct ProfileFactory(pub BbrProfile, pub Option<i64>);

impl ControllerFactory for ProfileFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(XrayBbr::new(self.0, now, mtu, mtu, self.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_sent_with_in_flight_passes_pre_send_bytes_without_double_counting() {
        let start = Instant::now();
        let mut bbr = XrayBbr::new(BbrProfile::Standard, start, 1200, 1200, None);

        // First packet sent with 0 pre-send in_flight must open the A0 anchor
        // and mark exiting_quiescence, producing a valid bandwidth sample on its
        // very first ACK.
        let tok1 = bbr.on_sent_with_in_flight(start, 1200, 0, 0, false);
        assert!(bbr.sender.is_exiting_quiescence());
        let ack_time = start + Duration::from_millis(40);
        bbr.on_rtt_sample(ack_time, Duration::from_millis(40), false);
        bbr.record_ack(1200, tok1);
        bbr.on_congestion_event_end(ack_time, 1200);
        assert!(
            bbr.sender.bandwidth_estimate_bps() > 0,
            "first packet sent at in_flight=0 should open A0 anchor and yield a bandwidth sample"
        );
    }
}
