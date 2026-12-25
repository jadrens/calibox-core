use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::carrier::PacketCarrier;
use crate::clock::Instant;

/// Maximum pending unvalidated paths allowed concurrently per connection.
pub(super) const MAX_VALIDATING_PATHS: usize = 2;
/// Maximum retries for an unanswered `PathChallenge` during validation.
pub(super) const MAX_VALIDATION_RETRIES: u8 = 4;
/// Anti-amplification factor before a server validates a new client source address.
pub(super) const ANTI_AMP_FACTOR: u64 = 3;
/// Minimum interval before sending a single probe packet over a sidelined lossy path.
const SIDELINE_PROBE_INTERVAL: Duration = Duration::from_millis(2_500);
/// Minimum sample count before sidelining a lossy path.
const SIDELINE_MIN_SAMPLES: u64 = 24;
/// Loss-rate delta above the healthiest active path required to sideline a path.
const SIDELINE_LOSS_DELTA: f64 = 0.05;

#[derive(Clone, Debug)]
pub(super) enum PathState {
    Validating {
        challenge: [u8; 8],
        retries: u8,
        last_sent: Instant,
        rx_bytes: u64,
        tx_bytes: u64,
        /// When promoted on the client, retire the oldest other active path (port-hopping).
        retire_oldest: bool,
    },
    Active {
        promoted_at: Instant,
        last_rx: Instant,
        last_probe: Instant,
        tx_packets_since_rx: u32,
    },
    Draining {
        until: Instant,
    },
}

pub(super) struct PathEntry {
    pub(super) path_id: u16,
    pub(super) local_id: u16,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    /// Dropping or sending `true` stops the client-side RX reader task for this carrier.
    pub(super) stop_tx: Option<watch::Sender<bool>>,
    pub(super) state: PathState,
}

impl PathEntry {
    #[inline]
    pub(super) fn is_active(&self) -> bool {
        matches!(self.state, PathState::Active { .. })
    }

    #[inline]
    pub(super) fn is_validating(&self) -> bool {
        matches!(self.state, PathState::Validating { .. })
    }

    #[inline]
    pub(super) fn is_draining(&self) -> bool {
        matches!(self.state, PathState::Draining { .. })
    }
}

/// Outbound path choice returned by [`PathTable::select_tx_path`].
#[derive(Clone)]
pub(super) struct TxRoute {
    pub(super) path_id: u16,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
}

/// Action emitted by [`PathTable`] for the driver to execute.
pub(super) enum PathAction {
    /// Send a `PathChallenge` on the specified path.
    SendChallenge {
        path_id: u16,
        peer_addr: SocketAddr,
        carrier: Arc<dyn PacketCarrier>,
        data: [u8; 8],
    },
    /// Send a `PathAbandon` frame on the retiring path.
    SendAbandon {
        path_id: u16,
        peer_addr: SocketAddr,
        carrier: Arc<dyn PacketCarrier>,
    },
}

/// Multi-path state machine supporting both `adtp-udp` and `adtp-ftcp-*` carriers.
pub(super) struct PathTable {
    is_client: bool,
    entries: Vec<PathEntry>,
    next_path_id: u16,
    next_local_id: u16,
    pub(super) allowed_max: usize,
    pub(super) desired_active: usize,
    rr_cursor: usize,
    rr_batch_left: u8,
    last_selected_id: u16,
    pub(super) path_switches: u64,
    pub(super) pending_ctrl:
        VecDeque<(u16, SocketAddr, Arc<dyn PacketCarrier>, crate::wire::Frame)>,
}

impl PathTable {
    pub(super) fn new(
        is_client: bool,
        initial_peer: SocketAddr,
        initial_carrier: Arc<dyn PacketCarrier>,
        initial_stop_tx: Option<watch::Sender<bool>>,
        allowed_max: usize,
        desired_active: usize,
        now: Instant,
    ) -> Self {
        let allowed_max = allowed_max.clamp(1, 8);
        let desired_active = desired_active.clamp(1, allowed_max);
        Self {
            is_client,
            entries: vec![PathEntry {
                path_id: 0,
                local_id: 0,
                peer_addr: initial_peer,
                carrier: initial_carrier,
                stop_tx: initial_stop_tx,
                state: PathState::Active {
                    promoted_at: now,
                    last_rx: now,
                    last_probe: now,
                    tx_packets_since_rx: 0,
                },
            }],
            next_path_id: 1,
            next_local_id: 1,
            allowed_max,
            desired_active,
            rr_cursor: 0,
            rr_batch_left: 0,
            last_selected_id: 0,
            path_switches: 0,
            pending_ctrl: VecDeque::new(),
        }
    }

    #[inline]
    pub(super) fn is_enabled(&self) -> bool {
        self.allowed_max > 1
    }

    #[inline]
    pub(super) fn alloc_local_id(&mut self) -> u16 {
        let id = self.next_local_id;
        self.next_local_id = self.next_local_id.wrapping_add(1).max(1);
        id
    }

    #[inline]
    pub(super) fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_active()).count()
    }

    #[inline]
    pub(super) fn validating_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_validating()).count()
    }

    #[inline]
    pub(super) fn total_live_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.is_draining()).count()
    }

    pub(super) fn has_validating_hop(&self) -> bool {
        self.entries.iter().any(|e| {
            matches!(
                e.state,
                PathState::Validating {
                    retire_oldest: true,
                    ..
                }
            )
        })
    }

    pub(super) fn get_by_id(&self, path_id: u16) -> Option<&PathEntry> {
        self.entries.iter().find(|e| e.path_id == path_id)
    }

    pub(super) fn get_by_tuple(&self, local_id: u16, peer_addr: SocketAddr) -> Option<&PathEntry> {
        self.entries
            .iter()
            .find(|e| e.local_id == local_id && e.peer_addr == peer_addr)
    }

    pub(super) fn primary_route(&self) -> TxRoute {
        let e = self
            .entries
            .iter()
            .find(|e| e.is_active())
            .unwrap_or(&self.entries[0]);
        TxRoute {
            path_id: e.path_id,
            peer_addr: e.peer_addr,
            carrier: Arc::clone(&e.carrier),
        }
    }

    pub(super) fn route_for_id(&self, path_id: u16) -> Option<TxRoute> {
        let e = self.get_by_id(path_id)?;
        Some(TxRoute {
            path_id: e.path_id,
            peer_addr: e.peer_addr,
            carrier: Arc::clone(&e.carrier),
        })
    }

    /// Register a newly bound client-side carrier in `Validating` state and return the
    /// `PathChallenge` action to transmit over it.
    pub(super) fn add_client_validating(
        &mut self,
        local_id: u16,
        peer_addr: SocketAddr,
        carrier: Arc<dyn PacketCarrier>,
        stop_tx: Option<watch::Sender<bool>>,
        challenge: [u8; 8],
        retire_oldest: bool,
        now: Instant,
    ) -> Option<PathAction> {
        if self.entries.len() >= 16 || self.validating_count() >= MAX_VALIDATING_PATHS + 4 {
            if let Some(tx) = stop_tx {
                let _ = tx.send(true);
            }
            return None;
        }
        let path_id = self.next_path_id;
        self.next_path_id = self.next_path_id.wrapping_add(1).max(1);
        self.entries.push(PathEntry {
            path_id,
            local_id,
            peer_addr,
            carrier: Arc::clone(&carrier),
            stop_tx,
            state: PathState::Validating {
                challenge,
                retries: 0,
                last_sent: now,
                rx_bytes: 0,
                tx_bytes: 0,
                retire_oldest,
            },
        });
        Some(PathAction::SendChallenge {
            path_id,
            peer_addr,
            carrier,
            data: challenge,
        })
    }

    /// Admit an authenticated packet arriving on `(local_id, src)`. Returns `(path_id, optional_challenge)`.
    pub(super) fn on_authenticated_rx(
        &mut self,
        local_id: u16,
        src: SocketAddr,
        pkt_len: usize,
        server_challenge_fn: impl FnOnce() -> [u8; 8],
        now: Instant,
    ) -> Option<(u16, Option<PathAction>)> {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.local_id == local_id && e.peer_addr == src)
        {
            let entry = &mut self.entries[pos];
            match &mut entry.state {
                PathState::Active {
                    last_rx,
                    tx_packets_since_rx,
                    ..
                } => {
                    *last_rx = now;
                    *tx_packets_since_rx = 0;
                }
                PathState::Validating { rx_bytes, .. } => {
                    *rx_bytes = rx_bytes.saturating_add(pkt_len as u64);
                }
                PathState::Draining { .. } => {}
            }
            return Some((entry.path_id, None));
        }

        if self.is_client {
            return None;
        }
        // Server admits new authenticated client source addresses into Validating slots.
        if self.validating_count() >= MAX_VALIDATING_PATHS {
            // Evict the oldest validating slot only if it is stale (> 1s).
            let stale_idx = self
                .entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| match e.state {
                    PathState::Validating { last_sent, .. }
                        if now.saturating_duration_since(last_sent) >= Duration::from_secs(1) =>
                    {
                        Some((i, last_sent))
                    }
                    _ => None,
                })
                .min_by_key(|(_, ts)| *ts)
                .map(|(i, _)| i);
            let Some(idx) = stale_idx else {
                return None;
            };
            self.entries.remove(idx);
        }
        if self.entries.len() >= 16 {
            return None;
        }
        let path_id = self.next_path_id;
        self.next_path_id = self.next_path_id.wrapping_add(1).max(1);
        let carrier = Arc::clone(&self.entries[0].carrier);
        let challenge = server_challenge_fn();
        self.entries.push(PathEntry {
            path_id,
            local_id,
            peer_addr: src,
            carrier: Arc::clone(&carrier),
            stop_tx: None,
            state: PathState::Validating {
                challenge,
                retries: 0,
                last_sent: now,
                rx_bytes: pkt_len as u64,
                tx_bytes: 0,
                retire_oldest: false,
            },
        });
        Some((
            path_id,
            Some(PathAction::SendChallenge {
                path_id,
                peer_addr: src,
                carrier,
                data: challenge,
            }),
        ))
    }

    /// Check and account anti-amplification budget before sending on a `Validating` path.
    pub(super) fn allow_ctrl_tx(&mut self, path_id: u16, bytes: usize) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|e| e.path_id == path_id) else {
            return false;
        };
        if let PathState::Validating {
            rx_bytes, tx_bytes, ..
        } = &mut entry.state
            && !self.is_client
        {
            let budget = rx_bytes.saturating_mul(ANTI_AMP_FACTOR);
            if tx_bytes.saturating_add(bytes as u64) > budget {
                return false;
            }
            *tx_bytes = tx_bytes.saturating_add(bytes as u64);
        }
        true
    }

    /// Promote a `Validating` path when its matching `PathResponse` arrives.
    /// Returns any `SendAbandon` action for a retired older path.
    pub(super) fn on_path_response(
        &mut self,
        path_id: u16,
        data: [u8; 8],
        srtt_us: u64,
        now: Instant,
    ) -> Vec<PathAction> {
        let mut actions = Vec::new();
        let Some(pos) = self.entries.iter().position(|e| e.path_id == path_id) else {
            return actions;
        };
        let retire_oldest = match self.entries[pos].state {
            PathState::Validating {
                challenge,
                retire_oldest,
                ..
            } if challenge == data => retire_oldest,
            _ => return actions,
        };
        self.entries[pos].state = PathState::Active {
            promoted_at: now,
            last_rx: now,
            last_probe: now,
            tx_packets_since_rx: 0,
        };
        self.path_switches = self.path_switches.saturating_add(1);
        let drain_dur = Duration::from_micros(srtt_us.saturating_mul(3))
            .clamp(Duration::from_secs(2), Duration::from_secs(6));
        let promoted_id = path_id;
        let should_retire =
            |table: &PathTable| retire_oldest || table.active_count() > table.desired_active;
        while should_retire(self) && self.active_count() > 1 {
            let Some(old_idx) = self
                .entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| match e.state {
                    PathState::Active { promoted_at, .. } if e.path_id != promoted_id => {
                        Some((i, promoted_at))
                    }
                    _ => None,
                })
                .min_by_key(|(_, ts)| *ts)
                .map(|(i, _)| i)
            else {
                break;
            };
            let old = &mut self.entries[old_idx];
            old.state = PathState::Draining {
                until: now + drain_dur,
            };
            if self.is_client {
                actions.push(PathAction::SendAbandon {
                    path_id: old.path_id,
                    peer_addr: old.peer_addr,
                    carrier: Arc::clone(&old.carrier),
                });
            }
            // Only retire one oldest path for a single hop unless strictly over cap.
            if retire_oldest && self.active_count() <= self.desired_active {
                break;
            }
        }
        actions
    }

    /// Handle an incoming `PathAbandon` frame on `path_id`.
    pub(super) fn on_path_abandon(&mut self, path_id: u16, srtt_us: u64, now: Instant) {
        if self.active_count() <= 1 {
            return;
        }
        let drain_dur = Duration::from_micros(srtt_us.saturating_mul(3))
            .clamp(Duration::from_secs(2), Duration::from_secs(6));
        if let Some(entry) = self.entries.iter_mut().find(|e| e.path_id == path_id)
            && entry.is_active()
        {
            entry.state = PathState::Draining {
                until: now + drain_dur,
            };
            self.path_switches = self.path_switches.saturating_add(1);
        }
    }

    /// Update single-path peer address (used only when multi-path is NOT negotiated).
    pub(super) fn update_single_peer_addr(&mut self, new_peer: SocketAddr) {
        if let Some(entry) = self.entries.first_mut() {
            entry.peer_addr = new_peer;
        }
    }

    /// Select an outbound active path. Keeps each GSO/mmsg batch on one carrier by advancing
    /// round-robin every `batch_stride` packets (default 8).
    pub(super) fn select_tx_path(
        &mut self,
        now: Instant,
        loss_fn: impl Fn(u16) -> (f64, u64),
    ) -> TxRoute {
        let active_indices: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.is_active().then_some(i))
            .collect();
        if active_indices.len() <= 1 {
            return self.primary_route();
        }
        if self.rr_batch_left > 0
            && let Some(e) = self
                .entries
                .iter()
                .find(|e| e.path_id == self.last_selected_id && e.is_active())
        {
            self.rr_batch_left -= 1;
            return TxRoute {
                path_id: e.path_id,
                peer_addr: e.peer_addr,
                carrier: Arc::clone(&e.carrier),
            };
        }

        let mut best_loss = f64::MAX;
        let mut has_healthy = false;
        let mut stats = Vec::with_capacity(active_indices.len());
        for &idx in &active_indices {
            let (loss, samples) = loss_fn(self.entries[idx].path_id);
            if samples >= SIDELINE_MIN_SAMPLES {
                best_loss = best_loss.min(loss);
                has_healthy = true;
            }
            stats.push((idx, loss, samples));
        }

        let len = stats.len();
        let mut chosen_idx = stats[self.rr_cursor % len].0;
        for step in 0..len {
            let pos = (self.rr_cursor + step) % len;
            let (idx, loss, samples) = stats[pos];
            let sidelined = has_healthy
                && samples >= SIDELINE_MIN_SAMPLES
                && loss > best_loss + SIDELINE_LOSS_DELTA;
            if !sidelined {
                chosen_idx = idx;
                self.rr_cursor = (pos + 1) % len;
                break;
            }
            if let PathState::Active { last_probe, .. } = &mut self.entries[idx].state
                && now.saturating_duration_since(*last_probe) >= SIDELINE_PROBE_INTERVAL
            {
                *last_probe = now;
                self.rr_cursor = (pos + 1) % len;
                self.rr_batch_left = 0;
                self.last_selected_id = self.entries[idx].path_id;
                return TxRoute {
                    path_id: self.entries[idx].path_id,
                    peer_addr: self.entries[idx].peer_addr,
                    carrier: Arc::clone(&self.entries[idx].carrier),
                };
            }
        }
        let chosen = &mut self.entries[chosen_idx];
        if let PathState::Active {
            tx_packets_since_rx,
            ..
        } = &mut chosen.state
        {
            *tx_packets_since_rx = tx_packets_since_rx.saturating_add(1);
        }
        self.last_selected_id = chosen.path_id;
        self.rr_batch_left = 7;
        TxRoute {
            path_id: chosen.path_id,
            peer_addr: chosen.peer_addr,
            carrier: Arc::clone(&chosen.carrier),
        }
    }

    pub(super) fn note_tx_on_path(&mut self, path_id: u16) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.path_id == path_id)
            && let PathState::Active {
                tx_packets_since_rx,
                ..
            } = &mut entry.state
        {
            *tx_packets_since_rx = tx_packets_since_rx.saturating_add(1);
        }
    }

    /// Periodic maintenance: retry/expire validating paths, sideline dead paths, reap drained paths.
    /// Returns `(actions_to_send, retired_path_ids)`.
    pub(super) fn on_timer(
        &mut self,
        srtt_us: u64,
        pto: Duration,
        now: Instant,
    ) -> (Vec<PathAction>, Vec<u16>) {
        let mut actions = Vec::new();
        let mut retired = Vec::new();
        let retry_interval =
            Duration::from_micros(srtt_us.saturating_mul(2)).max(Duration::from_millis(250));
        let dead_idle = (pto * 2).max(Duration::from_millis(1_500));

        // 1) Retry or expire validating paths.
        let mut drop_indices = Vec::new();
        for (i, entry) in self.entries.iter_mut().enumerate() {
            match &mut entry.state {
                PathState::Validating {
                    challenge,
                    retries,
                    last_sent,
                    ..
                } => {
                    if now.saturating_duration_since(*last_sent) >= retry_interval {
                        if *retries >= MAX_VALIDATION_RETRIES {
                            drop_indices.push(i);
                        } else {
                            *retries += 1;
                            *last_sent = now;
                            actions.push(PathAction::SendChallenge {
                                path_id: entry.path_id,
                                peer_addr: entry.peer_addr,
                                carrier: Arc::clone(&entry.carrier),
                                data: *challenge,
                            });
                        }
                    }
                }
                PathState::Draining { until } if now >= *until => {
                    drop_indices.push(i);
                }
                _ => {}
            }
        }

        // Remove expired entries from highest index down.
        drop_indices.sort_unstable();
        drop_indices.dedup();
        for idx in drop_indices.into_iter().rev() {
            let entry = self.entries.remove(idx);
            if let Some(tx) = entry.stop_tx {
                let _ = tx.send(true);
            }
            retired.push(entry.path_id);
        }

        // 2) Move completely silent active paths to Draining when another active path is healthy.
        let active_n = self.active_count();
        if active_n > 1 {
            let mut to_drain = Vec::new();
            for entry in &self.entries {
                if let PathState::Active {
                    last_rx,
                    tx_packets_since_rx,
                    ..
                } = entry.state
                    && tx_packets_since_rx >= 4
                    && now.saturating_duration_since(last_rx) >= dead_idle
                {
                    to_drain.push(entry.path_id);
                }
            }
            for pid in to_drain {
                if self.active_count() <= 1 {
                    break;
                }
                if let Some(entry) = self.entries.iter_mut().find(|e| e.path_id == pid) {
                    entry.state = PathState::Draining {
                        until: now + Duration::from_secs(2),
                    };
                    self.path_switches = self.path_switches.saturating_add(1);
                }
            }
        }

        (actions, retired)
    }

    pub(super) fn stop_all(&mut self) {
        for entry in &mut self.entries {
            if let Some(tx) = entry.stop_tx.take() {
                let _ = tx.send(true);
            }
        }
    }
}
