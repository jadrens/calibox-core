//! Weighted token distribution for one direction.
//!
//! Every class has its own balance. The link's tokens are split over the busy classes by
//! weight, and what a class cannot use spills over to the others, so nothing is wasted
//! while the shares hold under load. A flow is charged after it moved data and has to wait
//! before its next operation while its class is in debt.

use crate::{
    Bandwidth, Limit,
    auto::{Auto, Sample, WINDOW},
};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::Instant;

const MAX_OP: usize = 64 * 1024;
const MIN_OP: usize = 4 * 1024;
/// A class takes part in the distribution this long after its last use.
const LINGER: Duration = Duration::from_millis(100);
const REFILL: Duration = Duration::from_millis(1);
const MAX_SLEEP: Duration = Duration::from_millis(10);

/// Wakes the one operation a gate can be waiting for.
#[derive(Default)]
struct Waiter {
    ready: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

struct Bucket {
    rate: f64,
    depth: f64,
    tokens: f64,
    filled_at: Instant,
}

struct Class {
    weight: f64,
    bucket: Option<Bucket>,
    credit: f64,
    /// Total bytes ever charged. A waiter is due once the debt up to its position is paid.
    charged: u64,
    queue: VecDeque<(u64, Arc<Waiter>)>,
    used_at: Instant,
    active: bool,
}

impl Class {
    fn limit_debt(&self, position: u64) -> f64 {
        let later = (self.charged - position) as f64;
        self.bucket.as_ref().map_or(0.0, |b| -(b.tokens + later))
    }

    fn link_debt(&self, position: u64) -> f64 {
        -(self.credit + (self.charged - position) as f64)
    }
}

struct State {
    sharing: bool,
    cap: Option<f64>,
    auto: Option<Auto>,
    /// Tokens no busy class could take, kept for the next one to wake up.
    spare: f64,
    window: Window,
    classes: Vec<Class>,
    /// Indices of classes in use, so idle rules cost nothing.
    active: Vec<usize>,
    refilled_at: Instant,
    driving: bool,
}

struct Window {
    start: Instant,
    bytes: u64,
    blocked: bool,
    class: Option<usize>,
    contended: bool,
}

impl Window {
    fn new(start: Instant) -> Self {
        Self {
            start,
            bytes: 0,
            blocked: false,
            class: None,
            contended: false,
        }
    }
}

impl State {
    /// The rate shared out right now, if any.
    fn link(&self) -> Option<f64> {
        self.cap.filter(|_| self.sharing)
    }

    /// How long until `class` pays off its debt up to `position`, at best.
    fn wait(&self, class: usize, position: u64) -> Option<Duration> {
        let class = &self.classes[class];
        let mut wait = 0f64;
        if let Some(bucket) = &class.bucket {
            wait = class.limit_debt(position) / bucket.rate;
        }
        if let Some(cap) = self.link() {
            wait = wait.max(class.link_debt(position) / cap);
        }
        (wait > 0.0).then(|| Duration::from_secs_f64(wait))
    }

    fn ceiling(cap: f64) -> f64 {
        (cap * 0.01).max(32.0 * 1024.0)
    }

    fn set_cap(&mut self, cap: Option<f64>) {
        let start = self.cap.is_none() && cap.is_some();
        self.cap = cap;
        if start {
            self.reset_credit();
        }
    }

    /// Start sharing from a clean slate.
    fn reset_credit(&mut self) {
        self.spare = 0.0;
        let credit = self.cap.map_or(0.0, Self::ceiling);
        for class in &mut self.classes {
            class.credit = credit;
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now - self.refilled_at;
        if elapsed < REFILL {
            return;
        }
        self.refilled_at = now;
        self.measure(now);
        let classes = &mut self.classes;
        self.active.retain(|&index| {
            let class = &mut classes[index];
            class.active = !class.queue.is_empty() || now - class.used_at < LINGER;
            class.active
        });
        for &index in &self.active {
            if let Some(bucket) = &mut self.classes[index].bucket {
                bucket.refill(now);
            }
        }
        if let Some(cap) = self.link() {
            let ceiling = Self::ceiling(cap);
            let unused = self.share(cap * elapsed.as_secs_f64(), ceiling);
            self.spare = (self.spare + unused).min(ceiling);
        }
    }

    /// Hand out `pool` by weight. Full classes drop out and the rest share what is left.
    /// Returns what nobody could take.
    fn share(&mut self, mut pool: f64, ceiling: f64) -> f64 {
        while pool >= 1.0 {
            let hungry = |class: &Class| class.credit < ceiling;
            let weights: f64 = self
                .active
                .iter()
                .map(|&index| &self.classes[index])
                .filter(|class| hungry(class))
                .map(|class| class.weight)
                .sum();
            let mut spent = 0.0;
            for &index in &self.active {
                let class = &mut self.classes[index];
                if hungry(class) {
                    let given = (pool * class.weight / weights).min(ceiling - class.credit);
                    class.credit += given;
                    spent += given;
                }
            }
            if spent < 1.0 {
                break;
            }
            pool -= spent;
        }
        pool
    }

    fn measure(&mut self, now: Instant) {
        let elapsed = now - self.window.start;
        if elapsed < WINDOW {
            return;
        }
        let window = std::mem::replace(&mut self.window, Window::new(now));
        let Some(auto) = &mut self.auto else { return };
        if elapsed > WINDOW * 3 {
            auto.idle();
        } else {
            auto.sample(
                now,
                Sample {
                    rate: window.bytes as f64 / elapsed.as_secs_f64(),
                    blocked: window.blocked,
                    contended: window.contended,
                },
            );
        }
        let cap = auto.cap();
        self.set_cap(cap);
    }

    /// Record `bytes` and return whether the flow has to wait before its next operation.
    fn charge(&mut self, now: Instant, index: usize, bytes: usize, waiter: &Arc<Waiter>) -> bool {
        self.refill(now);
        let link = self.link();
        self.window.bytes += bytes as u64;
        let class = &mut self.classes[index];
        class.used_at = now;
        if !class.active {
            class.active = true;
            if let Some(cap) = link {
                // Take only what nobody used meanwhile, or pauses would mint bandwidth.
                let taken = (Self::ceiling(cap) - class.credit).clamp(0.0, self.spare);
                class.credit += taken;
                self.spare -= taken;
            }
            if let Some(bucket) = &mut class.bucket {
                bucket.refill(now);
            }
            self.active.push(index);
        }
        match self.window.class {
            None => self.window.class = Some(index),
            Some(first) => self.window.contended |= first != index,
        }
        class.charged += bytes as u64;
        if link.is_some() {
            class.credit -= bytes as f64;
        }
        if let Some(bucket) = &mut class.bucket {
            bucket.tokens -= bytes as f64;
        }
        let position = class.charged;
        let short = link.is_some() && class.link_debt(position) > 0.0;
        if !short && class.limit_debt(position) <= 0.0 && class.queue.is_empty() {
            return false;
        }
        self.window.blocked |= short;
        waiter.ready.store(false, Ordering::Relaxed);
        class.queue.push_back((position, waiter.clone()));
        true
    }

    /// Release every flow whose debt is paid. Returns how long the next one still needs.
    fn release(&mut self, due: &mut Vec<Arc<Waiter>>) -> Option<Duration> {
        let mut next: Option<Duration> = None;
        for slot in 0..self.active.len() {
            let index = self.active[slot];
            while let Some(&(position, _)) = self.classes[index].queue.front() {
                if let Some(wait) = self.wait(index, position) {
                    next = Some(next.map_or(wait, |other| other.min(wait)));
                    break;
                }
                due.extend(
                    self.classes[index]
                        .queue
                        .pop_front()
                        .map(|(_, waiter)| waiter),
                );
            }
        }
        next
    }

    /// Smaller operations at low rates keep one flow from blocking its class for long.
    fn op_size(&self, class: usize) -> usize {
        let limit = self.classes[class].bucket.as_ref().map(|b| b.rate);
        match (limit, self.link()) {
            (None, None) => MAX_OP,
            (limit, link) => {
                let rate = limit
                    .unwrap_or(f64::INFINITY)
                    .min(link.unwrap_or(f64::INFINITY));
                ((rate * 0.005) as usize).clamp(MIN_OP, MAX_OP)
            }
        }
    }
}

impl Bucket {
    fn refill(&mut self, now: Instant) {
        let elapsed = (now - self.filled_at).as_secs_f64();
        self.filled_at = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.depth);
    }
}

pub(crate) struct Shaper {
    state: Mutex<State>,
    sharing: AtomicBool,
}

impl Shaper {
    pub fn new(bandwidth: Bandwidth, default_weight: u32) -> Self {
        let (cap, auto) = match bandwidth {
            Bandwidth::Auto => (None, Some(Auto::new())),
            Bandwidth::Fixed(rate) => (Some(rate.bytes_per_sec() as f64), None),
        };
        let shaper = Self::empty(cap, auto);
        shaper.add_class(default_weight, None);
        shaper
    }

    /// One class, with nothing to share.
    pub fn limited(limit: Option<Limit>) -> Self {
        let shaper = Self::empty(None, None);
        shaper.add_class(1, limit);
        shaper
    }

    fn empty(cap: Option<f64>, auto: Option<Auto>) -> Self {
        let now = Instant::now();
        Self {
            state: Mutex::new(State {
                sharing: false,
                cap,
                auto,
                spare: 0.0,
                window: Window::new(now),
                classes: Vec::new(),
                active: Vec::new(),
                refilled_at: now,
                driving: false,
            }),
            sharing: AtomicBool::new(false),
        }
    }

    pub fn add_class(&self, weight: u32, limit: Option<Limit>) -> usize {
        let now = Instant::now();
        let mut state = self.state.lock();
        let credit = state.cap.map_or(0.0, State::ceiling);
        state.classes.push(Class {
            weight: f64::from(weight),
            bucket: limit.map(|limit| {
                let rate = limit.rate.bytes_per_sec() as f64;
                let depth = rate * limit.burst;
                Bucket {
                    rate,
                    depth,
                    tokens: depth,
                    filled_at: now,
                }
            }),
            credit,
            charged: 0,
            queue: VecDeque::new(),
            used_at: now,
            active: false,
        });
        state.classes.len() - 1
    }

    pub fn sharing(&self) -> bool {
        self.sharing.load(Ordering::Relaxed)
    }

    pub fn set_sharing(&self, enabled: bool) {
        self.sharing.store(enabled, Ordering::Relaxed);
        let mut state = self.state.lock();
        if enabled && !state.sharing {
            state.reset_credit();
        }
        state.sharing = enabled;
    }

    fn charge(self: &Arc<Self>, class: usize, bytes: usize, waiter: &Arc<Waiter>) -> (bool, usize) {
        let mut state = self.state.lock();
        let wait = state.charge(Instant::now(), class, bytes, waiter);
        let op = state.op_size(class);
        let start = wait && !state.driving;
        state.driving |= wait;
        drop(state);
        if start {
            tokio::spawn(self.clone().drive());
        }
        (wait, op)
    }

    /// Runs only while flows are waiting.
    async fn drive(self: Arc<Self>) {
        let mut due = Vec::new();
        loop {
            let next = {
                let mut state = self.state.lock();
                state.refill(Instant::now());
                let next = state.release(&mut due);
                state.driving = next.is_some();
                next
            };
            for waiter in due.drain(..) {
                waiter.ready.store(true, Ordering::Release);
                if let Some(waker) = waiter.waker.lock().take() {
                    waker.wake();
                }
            }
            let Some(next) = next else { return };
            tokio::time::sleep(next.clamp(REFILL, MAX_SLEEP)).await;
        }
    }
}

/// One direction of one flow.
pub(crate) struct Gate {
    shaper: Arc<Shaper>,
    class: usize,
    waiter: Arc<Waiter>,
    waiting: bool,
    op: usize,
}

impl Gate {
    pub fn new(shaper: Arc<Shaper>, class: usize) -> Self {
        let op = shaper.state.lock().op_size(class);
        Self {
            shaper,
            class,
            waiter: Arc::default(),
            waiting: false,
            op,
        }
    }

    /// Largest useful size of the next operation.
    pub fn op(&self) -> usize {
        self.op
    }

    pub fn is_open(&mut self) -> bool {
        if self.waiting && self.waiter.ready.load(Ordering::Acquire) {
            self.waiting = false;
        }
        !self.waiting
    }

    pub fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.is_open() {
            return Poll::Ready(());
        }
        *self.waiter.waker.lock() = Some(cx.waker().clone());
        // The driver may have released the flow before it could see the waker.
        if self.is_open() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub async fn open(&mut self) {
        std::future::poll_fn(|cx| self.poll_open(cx)).await;
    }

    /// Account for a finished operation. Call only while open.
    pub fn charge(&mut self, bytes: usize) {
        if bytes > 0 {
            debug_assert!(!self.waiting);
            (self.waiting, self.op) = self.shaper.charge(self.class, bytes, &self.waiter);
        }
    }
}
