//! Where the rest of a large ECH payload travels.
//!
//! A ClientHello with the largest payload that Chrome sends has no room for a block. It leaves with
//! the smallest one, which holds the block and the start of the application's payload. The rest goes
//! over a REALITY connection that the client keeps open for nothing else. The server joins the two.
//!
//! After a loss, redundant copies of each part travel over connections of their own. Within one
//! connection they would all wait for the packet that is missing.
use crate::vless::VlessStream;
use anyhow::{Result, ensure};
use rand::{Rng, RngCore, rngs::OsRng};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, split},
    sync::{mpsc, oneshot},
    time::{sleep_until, timeout},
};

/// The VLESS command of such a connection.
pub(crate) const COMMAND: u8 = 0x44;
/// How long the server waits for the rest before it upgrades the connection in place. Long enough
/// for one lost packet.
pub(crate) const WAIT: Duration = Duration::from_secs(1);
/// What nobody asked for is dropped after this time, and the client takes the connection for broken.
const UNCLAIMED: Duration = Duration::from_secs(10);
const UNCLAIMED_PER_USER: usize = 64;
/// A client closes the connection when its node had no traffic for this time.
const IDLE: Duration = Duration::from_secs(300);
const SERVER_IDLE: Duration = Duration::from_secs(900);
const RETRY: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(600);
const QUEUE: usize = 64;
const MAX_REST: usize = 128;
/// The most copies of a part, and thus connections.
const COPIES: usize = 4;
/// After this many answers in time for each copy, half of the copies are enough.
const CALM: usize = 16;
/// An answer that takes this much longer than half more than the fastest ones met a loss.
const JITTER: Duration = Duration::from_millis(20);

/// Names a ClientHello. Both sides take it from the block.
pub(crate) type Key = [u8; 16];

/// The end of an application's ECH payload.
#[derive(Clone)]
pub(crate) struct Part {
    pub(crate) key: Key,
    pub(crate) rest: Vec<u8>,
}

/// One TLS record. The padding hides that most parts have the same size.
fn encode(part: &Part) -> Vec<u8> {
    let padding: u8 = OsRng.r#gen();
    let mut data = part.key.to_vec();
    data.extend([part.rest.len() as u8, padding]);
    data.extend_from_slice(&part.rest);
    let end = data.len();
    data.resize(end + padding as usize, 0);
    OsRng.fill_bytes(&mut data[end..]);
    data
}

async fn decode(input: &mut (impl AsyncRead + Unpin)) -> Result<Part> {
    let mut head = [0; 18];
    input.read_exact(&mut head).await?;
    let [.., len, padding] = head;
    ensure!(len as usize <= MAX_REST, "oversized part");
    let mut rest = vec![0; len as usize + padding as usize];
    input.read_exact(&mut rest).await?;
    rest.truncate(len as usize);
    let key = head[..16].try_into()?;
    Ok(Part { key, rest })
}

/// Goes out together with the VLESS request, which would otherwise always have the same size.
pub(crate) fn greeting() -> Vec<u8> {
    encode(&Part {
        key: OsRng.r#gen(),
        rest: Vec::new(),
    })
}

/// Answers the connection that a part came from.
type Claims = mpsc::UnboundedSender<Tag>;
/// The start of a [`Key`]. It only has to tell apart what is on its way in one connection.
type Tag = [u8; 2];

fn tag(key: &Key) -> Tag {
    [key[0], key[1]]
}

enum Slot {
    Here {
        rest: Vec<u8>,
        since: Instant,
        /// One for each copy.
        claims: Vec<Claims>,
    },
    Wanted(oneshot::Sender<Vec<u8>>),
    /// Joined or given up. More copies may follow.
    Done(Instant),
}

/// The server's side: what arrived before its ClientHello, and who waits for the rest.
#[derive(Default)]
pub(crate) struct Parts(Mutex<HashMap<(usize, Key), Slot>>);

/// Ends the wait of a ClientHello.
struct Want<'a>(&'a Parts, (usize, Key));

impl Drop for Want<'_> {
    fn drop(&mut self) {
        let mut slots = self.0.0.lock().unwrap();
        slots.insert(self.1, Slot::Done(Instant::now()));
    }
}

impl Parts {
    fn put(&self, user: usize, part: Part, claim: &Claims) {
        let mut slots = self.0.lock().unwrap();
        slots.retain(|_, slot| match slot {
            Slot::Here { since, .. } | Slot::Done(since) => since.elapsed() < UNCLAIMED,
            Slot::Wanted(_) => true,
        });
        let id = (user, part.key);
        match slots.get_mut(&id) {
            Some(Slot::Here { claims, .. }) => {
                if claims.len() < COPIES {
                    claims.push(claim.clone());
                }
            }
            Some(slot) => {
                if let Slot::Wanted(waiting) = std::mem::replace(slot, Slot::Done(Instant::now())) {
                    let _ = waiting.send(part.rest);
                }
                let _ = claim.send(tag(&part.key));
            }
            None => {
                let here = |((owner, _), slot): &(&(usize, Key), &Slot)| {
                    *owner == user && matches!(slot, Slot::Here { .. })
                };
                if slots.iter().filter(here).count() < UNCLAIMED_PER_USER {
                    let slot = Slot::Here {
                        rest: part.rest,
                        since: Instant::now(),
                        claims: vec![claim.clone()],
                    };
                    slots.insert(id, slot);
                }
            }
        }
    }

    /// The rest of the ClientHello `key`, if it comes in time.
    pub(crate) async fn take(&self, user: usize, key: Key, wait: Duration) -> Option<Vec<u8>> {
        let id = (user, key);
        let receiver = {
            let mut slots = self.0.lock().unwrap();
            if let Some(Slot::Here { rest, claims, .. }) = slots.remove(&id) {
                for claim in claims {
                    let _ = claim.send(tag(&key));
                }
                slots.insert(id, Slot::Done(Instant::now()));
                return Some(rest);
            }
            let (sender, receiver) = oneshot::channel();
            slots.insert(id, Slot::Wanted(sender));
            receiver
        };
        let _want = Want(self, id);
        timeout(wait, receiver).await.ok()?.ok()
    }

    /// Takes parts from a client until it leaves. Each one that finds its ClientHello is answered.
    pub(crate) async fn serve(&self, stream: VlessStream, user: usize) -> Result<()> {
        let (mut read, mut write) = split(stream);
        let (claim, mut claims) = mpsc::unbounded_channel();
        let receive = async {
            loop {
                let part = timeout(SERVER_IDLE, decode(&mut read)).await??;
                if !part.rest.is_empty() {
                    self.put(user, part, &claim);
                }
            }
        };
        let answer = async {
            while let Some([a, b]) = claims.recv().await {
                let padding = OsRng.gen_range(16..80u8);
                let mut data = vec![0; 3 + padding as usize];
                OsRng.fill_bytes(&mut data[3..]);
                data[..3].copy_from_slice(&[a, b, padding]);
                write.write_all(&data).await?;
                write.flush().await?;
            }
            Ok(())
        };
        tokio::select! {
            result = receive => result,
            result = answer => result,
        }
    }
}

enum Phase {
    /// Not before this time.
    Down(Instant),
    Opening,
    Up(mpsc::Sender<Part>),
}

struct Link {
    phase: Phase,
    failures: u32,
    /// When it last carried a part.
    sent: Instant,
}

struct State {
    links: [Link; COPIES],
    /// When the node last had a connection to carry.
    used: Instant,
    /// How many copies of a part leave.
    copies: usize,
    /// When their number last went up.
    raised: Instant,
    /// Answers in time since then.
    calm: usize,
    /// How long the fastest recent answers took.
    fastest: Duration,
}

impl State {
    fn new() -> Self {
        let now = Instant::now();
        let link = || Link {
            phase: Phase::Down(now),
            failures: 0,
            sent: now,
        };
        Self {
            links: std::array::from_fn(|_| link()),
            used: now,
            copies: 1,
            raised: now,
            calm: 0,
            fastest: Duration::MAX,
        }
    }

    /// Learns from the answer to a part sent at `sent`. TCP repairs a loss by itself, but it takes
    /// at least another round trip.
    fn answered(&mut self, sent: Instant) {
        let took = sent.elapsed();
        let limit = self.fastest.saturating_add(self.fastest / 2);
        let late = took > limit.saturating_add(JITTER);
        // It may grow again, as the route can change.
        self.fastest = took.min(self.fastest.saturating_add(self.fastest / 16));
        if !late {
            self.calm += 1;
            if self.calm >= CALM * self.copies {
                self.calm = 0;
                self.copies = (self.copies / 2).max(1);
            }
            return;
        }
        self.calm = 0;
        // The copies of one part count once.
        if sent > self.raised && self.copies < COPIES {
            self.raised = Instant::now();
            self.copies *= 2;
            tracing::debug!(
                ?took,
                copies = self.copies,
                "loss on the dirtls side channel"
            );
        }
    }
}

/// The client's side: the connections of one node.
pub(crate) struct SideChannel(Mutex<State>);

impl SideChannel {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(State::new()))
    }

    /// Notes that the node is in use, and returns the connections that the caller has to open.
    pub(crate) fn wanted(&self) -> Vec<usize> {
        let mut state = self.0.lock().unwrap();
        let now = Instant::now();
        state.used = now;
        let copies = state.copies;
        let mut wanted = Vec::new();
        for (index, link) in state.links.iter_mut().take(copies).enumerate() {
            if matches!(link.phase, Phase::Down(after) if after <= now) {
                link.phase = Phase::Opening;
                wanted.push(index);
            }
        }
        wanted
    }

    pub(crate) fn is_up(&self) -> bool {
        let state = self.0.lock().unwrap();
        let up = |link: &Link| matches!(&link.phase, Phase::Up(parts) if !parts.is_closed());
        state.links.iter().any(up)
    }

    /// False if the part cannot leave now.
    pub(crate) fn send(&self, part: &Part) -> bool {
        let mut state = self.0.lock().unwrap();
        let copies = state.copies;
        let mut up: Vec<_> = (state.links.iter_mut())
            .filter_map(|link| match &link.phase {
                Phase::Up(parts) if !parts.is_closed() => Some((parts.clone(), &mut link.sent)),
                _ => None,
            })
            .take(copies)
            .collect();
        let mut left = false;
        // While connections are missing, some carry two copies. The second one at least makes TCP
        // notice the loss of the first sooner.
        for copy in 0..copies {
            let count = up.len().max(1);
            if let Some((parts, sent)) = up.get_mut(copy % count)
                && parts.try_send(part.clone()).is_ok()
            {
                **sent = Instant::now();
                left = true;
            }
        }
        left
    }

    /// The network changed, so the connections are of no use any more.
    pub(crate) fn reset(&self) {
        *self.0.lock().unwrap() = State::new();
    }

    /// Accepts parts and never delivers them.
    #[cfg(test)]
    pub(crate) fn lose_parts(&self) -> mpsc::Receiver<Part> {
        let (sender, parts) = mpsc::channel(QUEUE);
        self.0.lock().unwrap().links[0].phase = Phase::Up(sender);
        parts
    }

    #[cfg(test)]
    pub(crate) fn copies(&self) -> usize {
        self.0.lock().unwrap().copies
    }

    pub(crate) fn failed(&self, index: usize) {
        let link = &mut self.0.lock().unwrap().links[index];
        let wait = RETRY.saturating_mul(1 << link.failures.min(5));
        link.failures += 1;
        link.phase = Phase::Down(Instant::now() + wait.min(RETRY_MAX));
    }

    /// Sends parts over an accepted connection. It ends with the node, or when it is idle or broken.
    pub(crate) async fn run(self: Arc<Self>, index: usize, stream: VlessStream) {
        let (sender, parts) = mpsc::channel(QUEUE);
        // Only the state may hold the sender, as the connection ends with it.
        let weak = sender.downgrade();
        let started = Instant::now();
        {
            let link = &mut self.0.lock().unwrap().links[index];
            link.phase = Phase::Up(sender);
            link.sent = started;
        }
        let side = Arc::downgrade(&self);
        drop(self);
        let result = Self::carry(&side, index, stream, parts).await;
        tracing::debug!(?result, "dirtls side channel ended");
        let Some(side) = side.upgrade() else {
            return;
        };
        {
            let link = &mut side.0.lock().unwrap().links[index];
            // After a reset, another connection may have taken over.
            match (&link.phase, weak.upgrade()) {
                (Phase::Up(parts), Some(own)) if parts.same_channel(&own) => {}
                _ => return,
            }
            link.phase = Phase::Down(Instant::now());
        }
        if matches!(result, Ok(false)) || started.elapsed() < RETRY {
            side.failed(index);
        }
    }

    /// False if the server did not find the ClientHello of a part.
    async fn carry(
        side: &Weak<Self>,
        index: usize,
        stream: VlessStream,
        mut parts: mpsc::Receiver<Part>,
    ) -> Result<bool> {
        let (mut read, mut write) = split(stream);
        let sent = Mutex::new(VecDeque::<(Tag, Instant)>::new());
        let answers = async {
            loop {
                let mut head = [0; 3];
                read.read_exact(&mut head).await?;
                read.read_exact(&mut vec![0; head[2] as usize]).await?;
                let at = {
                    let mut sent = sent.lock().unwrap();
                    let found = sent.iter().position(|(tag, _)| *tag == head[..2]);
                    found.and_then(|i| sent.remove(i))
                };
                if let Some((_, at)) = at
                    && let Some(side) = side.upgrade()
                {
                    let mut state = side.0.lock().unwrap();
                    state.links[index].failures = 0;
                    state.answered(at);
                }
            }
        };
        let send = async {
            loop {
                let oldest = sent.lock().unwrap().front().copied();
                let until = match (oldest, side.upgrade()) {
                    (Some((_, sent)), _) => sent + UNCLAIMED,
                    (None, Some(side)) => {
                        let state = side.0.lock().unwrap();
                        // The others are only there for copies.
                        let used = if index == 0 {
                            state.used
                        } else {
                            state.links[index].sent
                        };
                        used + IDLE
                    }
                    (None, None) => break,
                };
                if until <= Instant::now() {
                    write.shutdown().await?;
                    return Ok(oldest.is_none());
                }
                tokio::select! {
                    part = parts.recv() => {
                        let Some(part) = part else { break };
                        sent.lock().unwrap().push_back((tag(&part.key), Instant::now()));
                        write.write_all(&encode(&part)).await?;
                        write.flush().await?;
                    }
                    () = sleep_until(until.into()) => {}
                }
            }
            write.shutdown().await?;
            Ok(true)
        };
        tokio::select! {
            result = answers => result,
            result = send => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(key: u8) -> Part {
        Part {
            key: [key; 16],
            rest: vec![key; MAX_REST],
        }
    }

    #[tokio::test]
    async fn parts_survive_the_wire_and_differ_in_size() -> Result<()> {
        let mut sizes = std::collections::HashSet::new();
        for key in 0..50 {
            let data = encode(&part(key));
            sizes.insert(data.len());
            let mut input = &data[..];
            let got = decode(&mut input).await?;
            assert!(got.key == [key; 16] && got.rest == vec![key; MAX_REST]);
            assert!(input.is_empty());
        }
        assert!(sizes.len() > 20);
        let mut large = encode(&part(1));
        large[16] = MAX_REST as u8 + 1;
        assert!(decode(&mut &large[..]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn either_half_may_come_first() {
        let parts = Parts::default();
        let (claim, mut claims) = mpsc::unbounded_channel();
        parts.put(1, part(7), &claim);
        parts.put(1, part(7), &claim);
        // Another user cannot take it.
        assert!(parts.take(2, [7; 16], WAIT / 10).await.is_none());
        assert!(claims.try_recv().is_err());
        assert!(parts.take(1, [7; 16], WAIT).await.is_some());
        let late = async {
            tokio::time::sleep(WAIT / 10).await;
            parts.put(1, part(8), &claim);
        };
        let (got, ()) = tokio::join!(parts.take(1, [8; 16], WAIT), late);
        assert_eq!(got, Some(vec![8; MAX_REST]));
        // Copies that come later are answered, also when nobody waits any more.
        parts.put(1, part(8), &claim);
        parts.put(2, part(7), &claim);
        let tags: Vec<_> = std::iter::from_fn(|| claims.try_recv().ok()).collect();
        assert_eq!(tags, [[7; 2], [7; 2], [8; 2], [8; 2], [7; 2]]);
    }

    #[test]
    fn unclaimed_parts_are_bounded_for_each_user() {
        let parts = Parts::default();
        let (claim, _claims) = mpsc::unbounded_channel();
        for key in 0..200 {
            parts.put(1, part(key), &claim);
        }
        parts.put(2, part(1), &claim);
        assert_eq!(parts.0.lock().unwrap().len(), UNCLAIMED_PER_USER + 1);
    }

    #[test]
    fn a_failure_delays_the_next_attempt() {
        let side = SideChannel::new();
        assert_eq!(side.wanted(), [0]);
        assert!(side.wanted().is_empty(), "already opening");
        side.failed(0);
        assert!(side.wanted().is_empty() && !side.is_up() && !side.send(&part(1)));
        side.reset();
        assert_eq!(side.wanted(), [0]);
    }

    #[test]
    fn a_loss_doubles_the_copies_until_the_line_is_calm() {
        let side = SideChannel::new();
        let answer = |millis| {
            let sent = Instant::now() - Duration::from_millis(millis);
            let mut state = side.0.lock().unwrap();
            state.raised = state.raised.min(sent - Duration::from_millis(1));
            state.answered(sent);
        };
        answer(100);
        answer(140);
        assert_eq!(side.copies(), 1);
        answer(400);
        assert_eq!(side.copies(), 2);
        assert_eq!(side.wanted(), [0, 1]);
        // Another late copy of a part from before the change says nothing new.
        side.0.lock().unwrap().raised = Instant::now();
        side.0
            .lock()
            .unwrap()
            .answered(Instant::now() - Duration::from_millis(400));
        assert_eq!(side.copies(), 2);
        answer(400);
        answer(400);
        assert_eq!(side.copies(), COPIES);
        for (answers, copies) in [(CALM * 4, 2), (CALM * 2, 1), (CALM, 1)] {
            (0..answers).for_each(|_| answer(100));
            assert_eq!(side.copies(), copies);
        }
    }

    #[test]
    fn copies_leave_over_different_connections() {
        let side = SideChannel::new();
        let mut first = side.lose_parts();
        side.0.lock().unwrap().copies = 2;
        assert!(side.send(&part(1)));
        assert_eq!(first.len(), 2);
        let (sender, second) = mpsc::channel(QUEUE);
        side.0.lock().unwrap().links[1].phase = Phase::Up(sender);
        while first.try_recv().is_ok() {}
        assert!(side.send(&part(1)));
        assert_eq!((first.len(), second.len()), (1, 1));
        // One of them is enough.
        drop(first);
        assert!(side.send(&part(1)) && side.is_up());
    }
}
