use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Notify;

use crate::clock::Instant;
use crate::wire::Frame;

const MIN_DATAGRAM_TX_BYTES: usize = 1024 * 1024;
const BYTES_PER_PACKET_SLOT: usize = 256;
const MIN_DATAGRAM_TX_MAX_AGE_US: u64 = 500_000;

pub(super) struct QueuedDatagram {
    pub(super) data: Bytes,
    pub(super) queued_at: Instant,
}

#[derive(Default)]
struct DatagramInner {
    queue: VecDeque<QueuedDatagram>,
    bytes: usize,
}

impl DatagramInner {
    fn evict_expired(&mut self, now: Instant, max_age: Option<Duration>) -> bool {
        let Some(max_age) = max_age else {
            return false;
        };
        let mut changed = false;
        while let Some(front) = self.queue.front() {
            if now.duration_since(front.queued_at) <= max_age {
                break;
            }
            let old = self.queue.pop_front().unwrap();
            self.bytes -= old.data.len();
            changed = true;
        }
        changed
    }

    fn evict_overflow(
        &mut self,
        incoming_bytes: usize,
        incoming_packets: usize,
        max_bytes: usize,
        max_packets: usize,
    ) {
        while (self.bytes + incoming_bytes > max_bytes
            || self.queue.len() + incoming_packets > max_packets)
            && let Some(old) = self.queue.pop_front()
        {
            self.bytes -= old.data.len();
        }
    }
}

/// Shared drop-oldest outbound datagram queue.
pub(super) struct DatagramQueue {
    inner: Mutex<DatagramInner>,
    max_bytes: usize,
    max_packets: usize,
    /// `0` before the driver starts; `max(500 ms, 2 * srtt)` in microseconds afterwards.
    max_age_us: AtomicU64,
    queued_len: AtomicUsize,
    queued_bytes: AtomicUsize,
    tx_notify: Arc<Notify>,
}

impl DatagramQueue {
    pub(super) fn new(conn_window: usize, tx_notify: Arc<Notify>) -> Self {
        let max_bytes = conn_window.max(MIN_DATAGRAM_TX_BYTES);
        let max_packets = max_bytes / BYTES_PER_PACKET_SLOT;
        Self {
            inner: Mutex::new(DatagramInner::default()),
            max_bytes,
            max_packets,
            max_age_us: AtomicU64::new(0),
            queued_len: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            tx_notify,
        }
    }

    #[inline]
    pub(super) fn tx_notify(&self) -> &Arc<Notify> {
        &self.tx_notify
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.queued_len.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(super) fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// How long the oldest datagram has been waiting.
    pub(super) fn waiting(&self, now: Instant) -> Duration {
        if self.is_empty() {
            return Duration::ZERO;
        }
        let inner = self.inner.lock().unwrap();
        let oldest = inner.queue.front();
        oldest.map_or(Duration::ZERO, |d| now.duration_since(d.queued_at))
    }

    #[inline]
    fn max_age(&self) -> Option<Duration> {
        match self.max_age_us.load(Ordering::Relaxed) {
            0 => None,
            us => Some(Duration::from_micros(us)),
        }
    }

    pub(super) fn start_driver(&self, now: Instant, initial_srtt_us: Option<u64>) {
        let mut inner = self.inner.lock().unwrap();
        for item in &mut inner.queue {
            item.queued_at = now;
        }
        self.set_srtt_us(initial_srtt_us.unwrap_or(0));
    }

    #[inline]
    pub(super) fn set_srtt_us(&self, srtt_us: u64) {
        let max_age_us = srtt_us.saturating_mul(2).max(MIN_DATAGRAM_TX_MAX_AGE_US);
        self.max_age_us.store(max_age_us, Ordering::Relaxed);
    }

    #[inline]
    fn sync_atomics(&self, inner: &DatagramInner) {
        self.queued_bytes.store(inner.bytes, Ordering::Release);
        self.queued_len.store(inner.queue.len(), Ordering::Release);
    }

    pub(super) fn push(&self, data: Bytes) {
        let len = data.len();
        if len > self.max_bytes {
            return;
        }
        let now = Instant::now();
        let max_age = self.max_age();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.evict_expired(now, max_age);
            inner.evict_overflow(len, 1, self.max_bytes, self.max_packets);
            inner.bytes += len;
            inner.queue.push_back(QueuedDatagram {
                data,
                queued_at: now,
            });
            self.sync_atomics(&inner);
        }
        self.tx_notify.notify_one();
    }

    pub(super) fn requeue_front(&self, data: Bytes, queued_at: Instant, now: Instant) {
        let len = data.len();
        if len > self.max_bytes {
            return;
        }
        let max_age = self.max_age();
        if max_age.is_some_and(|limit| now.duration_since(queued_at) > limit) {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.evict_expired(now, max_age);
        inner.bytes += len;
        inner.queue.push_front(QueuedDatagram { data, queued_at });
        inner.evict_overflow(0, 0, self.max_bytes, self.max_packets);
        self.sync_atomics(&inner);
    }

    pub(super) fn purge_expired(&self, now: Instant) {
        if self.is_empty() {
            return;
        }
        let Some(max_age) = self.max_age() else {
            return;
        };
        let mut inner = self.inner.lock().unwrap();
        if inner.evict_expired(now, Some(max_age)) {
            self.sync_atomics(&inner);
        }
    }

    pub(super) fn clear(&self) {
        if self.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.queue.clear();
        inner.bytes = 0;
        self.sync_atomics(&inner);
    }

    pub(super) fn pop_early(
        &self,
        header_overhead: usize,
        mut room: usize,
        frames: &mut Vec<Frame>,
    ) -> usize {
        if self.is_empty() {
            return room;
        }
        let mut inner = self.inner.lock().unwrap();
        while let Some(front) = inner.queue.front() {
            let need = front.data.len() + header_overhead;
            if need > room {
                break;
            }
            let item = inner.queue.pop_front().unwrap();
            inner.bytes -= item.data.len();
            room -= need;
            frames.push(Frame::Datagram { data: item.data });
        }
        self.sync_atomics(&inner);
        room
    }

    pub(super) fn pop_for_packet(
        &self,
        now: Instant,
        mut used: usize,
        budget: usize,
        max_unprotected: usize,
        mut packet_empty: bool,
        out: &mut Vec<QueuedDatagram>,
    ) {
        if self.is_empty() {
            return;
        }
        let max_age = self.max_age();
        let mut inner = self.inner.lock().unwrap();
        loop {
            inner.evict_expired(now, max_age);
            let Some(front) = inner.queue.front() else {
                break;
            };
            let need = 1 + crate::wire::varint_len(front.data.len() as u64) + front.data.len();
            if need > max_unprotected {
                let bad = inner.queue.pop_front().unwrap();
                inner.bytes -= bad.data.len();
                continue;
            }
            if used + need > budget && !packet_empty {
                break;
            }
            let item = inner.queue.pop_front().unwrap();
            inner.bytes -= item.data.len();
            used += need;
            packet_empty = false;
            out.push(item);
            if used >= budget {
                break;
            }
        }
        self.sync_atomics(&inner);
    }
}
