//! Finds out that a connection is dead long before its idle timeout.
//!
//! A server that restarted, or gave up on a client that slept, silently drops the packets of a
//! connection it does not know. It must: an answer would tell strangers what listens there. So
//! the client asks instead, with a `CLIENT_HELLO` for the old connection ID. It passes the same
//! checks as any handshake, and the server answers it only if the ID is unknown.
//!
//! Silence alone does not end a connection, since a short outage looks the same. It takes that
//! answer, or a new connection that works while the old one still hears nothing.

use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;

use super::connection::AdtpConnection;
use super::pool::PoolInner;
use crate::arq::RttEstimator;
use crate::clock::Instant;

/// Silence of the server after which its connection is in doubt, at least and at most.
const PATIENCE: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(5));
/// Where a second connection beside the old one is impossible, only silence can tell.
const LONE_PATIENCE: Duration = Duration::from_secs(10);
const MAX_PAUSE: Duration = Duration::from_secs(15);

/// `Some` while the server owes an answer for too long, with the patience that ran out.
pub(super) type Doubt = watch::Receiver<Option<Duration>>;

/// How long the server may take to answer.
///
/// A young connection knows its round trip but not yet how much that varies, and assumes half of
/// it. Three probe timeouts would be nine round trips then. Two are enough: by then the first
/// packet and a `PING` have had the time for an answer, and doubt alone ends nothing.
pub(super) fn patience(rtt: &RttEstimator) -> Duration {
    // The probe timeout has an upper limit, so it is too short on extremely slow paths.
    let slow = Duration::from_micros(rtt.srtt_us.saturating_mul(3));
    (rtt.pto() * 2).max(slow).clamp(PATIENCE.0, PATIENCE.1)
}

/// Watches in the driver whether the server answers.
pub(super) struct Liveness {
    doubt: watch::Sender<Option<Duration>>,
    /// Since when the server owes an answer without anything heard from it.
    waiting_since: Option<Instant>,
    pings: u32,
}

impl Liveness {
    pub(super) fn new(doubt: watch::Sender<Option<Duration>>) -> Self {
        Self {
            doubt,
            waiting_since: None,
            pings: 0,
        }
    }

    #[inline]
    pub(super) fn sent(&mut self, now: Instant) {
        if self.waiting_since.is_none() {
            self.waiting_since = Some(now);
        }
    }

    /// Call this after the acknowledgements of a packet are processed. `owed` tells whether some
    /// are still missing: the packet can be older than what waits for them.
    #[inline]
    pub(super) fn heard(&mut self, now: Instant, owed: bool) {
        self.waiting_since = owed.then_some(now);
        if self.pings > 0 {
            self.pings = 0;
            if self.doubt.borrow().is_some() {
                self.doubt.send_replace(None);
            }
        }
    }

    /// Whether to send a `PING` now. Lost ones are not sent again, so one is not enough.
    pub(super) fn tick(&mut self, now: Instant, patience: Duration) -> bool {
        let Some(since) = self.waiting_since else {
            return false;
        };
        let silence = now.saturating_duration_since(since);
        if silence >= patience && self.doubt.borrow().is_none() {
            self.doubt.send_replace(Some(patience));
        }
        let due = silence >= patience / 3 * (self.pings + 1);
        self.pings += u32::from(due);
        due
    }
}

/// Decide what becomes of a pooled connection whenever it is in doubt.
pub(super) async fn watch_over(pool: Weak<PoolInner>, conn: AdtpConnection, mut doubt: Doubt) {
    loop {
        // Fails when the driver is gone.
        let Ok(Some(patience)) = doubt.wait_for(Option::is_some).await.map(|d| *d) else {
            return;
        };
        let Some(pool) = pool.upgrade() else {
            return;
        };
        tracing::debug!(cid = conn.cid(), ?patience, "adtp server is silent");
        let dead = tokio::select! {
            biased;
            alive = async { doubt.wait_for(Option::is_none).await.is_ok() } => {
                if !alive {
                    return;
                }
                None
            }
            reason = pool.prove_dead(conn.cid(), patience) => Some(reason),
        };
        if let Some(reason) = dead {
            tracing::info!(cid = conn.cid(), reason, "adtp connection is dead");
            conn.abandon(reason);
            conn.closed().await;
        }
        pool.changed();
    }
}

impl PoolInner {
    /// Returns once it is certain that the connection is of no use, with the reason.
    async fn prove_dead(self: &Arc<Self>, cid: u32, patience: Duration) -> &'static str {
        if self.has_fixed_carrier() {
            tokio::time::sleep(LONE_PATIENCE.saturating_sub(patience)).await;
            return "the server does not answer";
        }
        let mut pause = Duration::from_secs(1);
        loop {
            // The ordinary case: a server that restarted answers in one round trip.
            let asked = tokio::time::timeout(patience * 2, self.handshake(Some(cid))).await;
            if matches!(asked, Ok(Ok(_))) {
                return "the server does not know this connection any more";
            }
            // It knows the connection, or cannot be reached. A connection that works now, while
            // this one still gets no answer to its pings, tells one from the other.
            let reached = match self.trusted() {
                Some(other) => {
                    other.probe();
                    true
                }
                None => self.dial().await.is_ok(),
            };
            if reached {
                tokio::time::sleep(patience * 2).await;
                if self.trusted().is_some() {
                    return "the server answers on new connections only";
                }
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(MAX_PAUSE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn doubts_after_unanswered_pings_and_trusts_the_first_answer() {
        let (tx, doubt) = watch::channel(None);
        let mut live = Liveness::new(tx);
        let start = Instant::now();
        assert!(
            !live.tick(start + MS * 60_000, MS * 1000),
            "nothing was sent"
        );
        live.sent(start);
        live.sent(start + MS * 900);
        let pings: Vec<u32> = (0..=999)
            .filter(|ms| live.tick(start + MS * *ms, MS * 1000))
            .collect();
        assert_eq!(pings, [334, 667]);
        assert!(doubt.borrow().is_none());
        assert!(live.tick(start + MS * 1001, MS * 1000));
        assert_eq!(*doubt.borrow(), Some(MS * 1000));
        live.heard(start + MS * 1500, true);
        assert!(doubt.borrow().is_none());
        assert!(!live.tick(start + MS * 1800, MS * 1000));
        assert!(live.tick(start + MS * 2500, MS * 1000));
        assert!(doubt.borrow().is_some(), "the rest was never answered");
        live.heard(start + MS * 2600, false);
        assert!(doubt.borrow().is_none());
        assert!(!live.tick(start + MS * 5000, MS * 1000));
    }

    #[test]
    fn waits_longer_on_slow_and_unsteady_paths() {
        let after = |rtts: &[u64]| {
            let mut rtt = RttEstimator::default();
            for ms in rtts {
                rtt.update(ms * 1000, 0);
            }
            patience(&rtt)
        };
        assert_eq!(after(&[50]), SEC);
        assert_eq!(after(&[200]), MS * 1200);
        assert_eq!(after(&[200; 20]), SEC);
        assert!(after(&[100, 900, 100, 900, 100, 900]) >= MS * 1800);
        assert_eq!(after(&[1500]), MS * 4500);
        assert_eq!(after(&[2500]), SEC * 5);
    }
}
