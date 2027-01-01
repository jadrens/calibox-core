//! Where the rest of a large ECH payload travels.
//!
//! A ClientHello with the largest payload that Chrome sends has no room for a block. It leaves with
//! the smallest one, which holds the block and the start of the application's payload. The rest goes
//! over a REALITY connection that the client keeps open for nothing else. The server joins the two.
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

enum Slot {
    Here {
        rest: Vec<u8>,
        since: Instant,
        claimed: mpsc::UnboundedSender<()>,
    },
    Wanted(oneshot::Sender<Vec<u8>>),
}

/// The server's side: what arrived before its ClientHello, and who waits for the rest.
#[derive(Default)]
pub(crate) struct Parts(Mutex<HashMap<(usize, Key), Slot>>);

/// Forgets a ClientHello that no longer waits.
struct Want<'a>(&'a Parts, (usize, Key));

impl Drop for Want<'_> {
    fn drop(&mut self) {
        let mut slots = self.0.0.lock().unwrap();
        if let Some(Slot::Wanted(_)) = slots.get(&self.1) {
            slots.remove(&self.1);
        }
    }
}

impl Parts {
    fn put(&self, user: usize, part: Part, claimed: &mpsc::UnboundedSender<()>) {
        let mut slots = self.0.lock().unwrap();
        let id = (user, part.key);
        let mut rest = part.rest;
        if let Some(Slot::Wanted(waiting)) = slots.remove(&id) {
            match waiting.send(rest) {
                Ok(()) => {
                    let _ = claimed.send(());
                    return;
                }
                Err(back) => rest = back,
            }
        }
        slots.retain(|_, slot| match slot {
            Slot::Here { since, .. } => since.elapsed() < UNCLAIMED,
            Slot::Wanted(_) => true,
        });
        let here = |((owner, _), slot): &(&(usize, Key), &Slot)| {
            *owner == user && matches!(slot, Slot::Here { .. })
        };
        if slots.iter().filter(here).count() < UNCLAIMED_PER_USER {
            let (since, claimed) = (Instant::now(), claimed.clone());
            slots.insert(
                id,
                Slot::Here {
                    rest,
                    since,
                    claimed,
                },
            );
        }
    }

    /// The rest of the ClientHello `key`, if it comes in time.
    pub(crate) async fn take(&self, user: usize, key: Key, wait: Duration) -> Option<Vec<u8>> {
        let id = (user, key);
        let receiver = {
            let mut slots = self.0.lock().unwrap();
            if let Some(Slot::Here { rest, claimed, .. }) = slots.remove(&id) {
                let _ = claimed.send(());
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
        let (claimed, mut claims) = mpsc::unbounded_channel();
        let receive = async {
            loop {
                let part = timeout(SERVER_IDLE, decode(&mut read)).await??;
                if !part.rest.is_empty() {
                    self.put(user, part, &claimed);
                }
            }
        };
        let answer = async {
            while claims.recv().await.is_some() {
                let padding = OsRng.gen_range(16..80u8);
                let mut data = vec![0; 1 + padding as usize];
                OsRng.fill_bytes(&mut data[1..]);
                data[0] = padding;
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

enum Link {
    /// Not before this time.
    Down(Instant),
    Opening,
    Up(mpsc::Sender<Part>),
}

struct State {
    link: Link,
    /// When the node last had a connection to carry.
    used: Instant,
    failures: u32,
}

/// The client's side: one connection for each node.
pub(crate) struct SideChannel(Mutex<State>);

impl SideChannel {
    pub(crate) fn new() -> Self {
        let now = Instant::now();
        Self(Mutex::new(State {
            link: Link::Down(now),
            used: now,
            failures: 0,
        }))
    }

    /// Notes that the node is in use. True if the caller has to open the connection.
    pub(crate) fn wanted(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        state.used = Instant::now();
        let open = matches!(state.link, Link::Down(after) if after <= state.used);
        if open {
            state.link = Link::Opening;
        }
        open
    }

    pub(crate) fn is_up(&self) -> bool {
        matches!(&self.0.lock().unwrap().link, Link::Up(parts) if !parts.is_closed())
    }

    /// False if the part cannot leave now.
    pub(crate) fn send(&self, part: Part) -> bool {
        match &self.0.lock().unwrap().link {
            Link::Up(parts) => parts.try_send(part).is_ok(),
            _ => false,
        }
    }

    /// The network changed, so the connection is of no use any more.
    pub(crate) fn reset(&self) {
        let mut state = self.0.lock().unwrap();
        state.link = Link::Down(Instant::now());
        state.failures = 0;
    }

    /// Accepts parts and never delivers them.
    #[cfg(test)]
    pub(crate) fn lose_parts(&self) -> mpsc::Receiver<Part> {
        let (sender, parts) = mpsc::channel(QUEUE);
        self.0.lock().unwrap().link = Link::Up(sender);
        parts
    }

    pub(crate) fn failed(&self) {
        let mut state = self.0.lock().unwrap();
        let wait = RETRY.saturating_mul(1 << state.failures.min(5));
        state.failures += 1;
        state.link = Link::Down(Instant::now() + wait.min(RETRY_MAX));
    }

    /// Sends parts over an accepted connection. It ends with the node, or when it is idle or broken.
    pub(crate) async fn run(self: Arc<Self>, stream: VlessStream) {
        let (sender, parts) = mpsc::channel(QUEUE);
        // Only the state may hold the sender, as the connection ends with it.
        let weak = sender.downgrade();
        self.0.lock().unwrap().link = Link::Up(sender);
        let side = Arc::downgrade(&self);
        drop(self);
        let started = Instant::now();
        let result = Self::carry(&side, stream, parts).await;
        tracing::debug!(?result, "dirtls side channel ended");
        let Some(side) = side.upgrade() else {
            return;
        };
        let current = {
            let mut state = side.0.lock().unwrap();
            // After a reset, another connection may have taken over.
            let current = match (&state.link, weak.upgrade()) {
                (Link::Up(parts), Some(own)) => parts.same_channel(&own),
                _ => false,
            };
            if current {
                state.link = Link::Down(Instant::now());
            }
            current
        };
        if current && (matches!(result, Ok(false)) || started.elapsed() < RETRY) {
            side.failed();
        }
    }

    /// False if the server did not find the ClientHello of a part.
    async fn carry(
        side: &Weak<Self>,
        stream: VlessStream,
        mut parts: mpsc::Receiver<Part>,
    ) -> Result<bool> {
        let (mut read, mut write) = split(stream);
        let sent = Mutex::new(VecDeque::<Instant>::new());
        let answers = async {
            loop {
                let padding = read.read_u8().await?;
                read.read_exact(&mut vec![0; padding as usize]).await?;
                sent.lock().unwrap().pop_front();
                if let Some(side) = side.upgrade() {
                    side.0.lock().unwrap().failures = 0;
                }
            }
        };
        let send = async {
            loop {
                let oldest = sent.lock().unwrap().front().copied();
                let until = match (oldest, side.upgrade()) {
                    (Some(sent), _) => sent + UNCLAIMED,
                    (None, Some(side)) => side.0.lock().unwrap().used + IDLE,
                    (None, None) => break,
                };
                if until <= Instant::now() {
                    write.shutdown().await?;
                    return Ok(oldest.is_none());
                }
                tokio::select! {
                    part = parts.recv() => {
                        let Some(part) = part else { break };
                        sent.lock().unwrap().push_back(Instant::now());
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
        let (claimed, mut claims) = mpsc::unbounded_channel();
        parts.put(1, part(7), &claimed);
        // Another user cannot take it.
        assert!(parts.take(2, [7; 16], WAIT).await.is_none());
        assert!(claims.try_recv().is_err());
        assert!(parts.take(1, [7; 16], WAIT).await.is_some());
        assert!(claims.try_recv().is_ok());
        let late = async {
            tokio::time::sleep(WAIT / 2).await;
            parts.put(1, part(8), &claimed);
        };
        let (got, ()) = tokio::join!(parts.take(1, [8; 16], WAIT), late);
        assert_eq!(got, Some(vec![8; MAX_REST]));
        assert!(claims.try_recv().is_ok());
        assert!(parts.0.lock().unwrap().is_empty());
    }

    #[test]
    fn unclaimed_parts_are_bounded_for_each_user() {
        let parts = Parts::default();
        let (claimed, _claims) = mpsc::unbounded_channel();
        for key in 0..200 {
            parts.put(1, part(key), &claimed);
        }
        parts.put(2, part(1), &claimed);
        assert_eq!(parts.0.lock().unwrap().len(), UNCLAIMED_PER_USER + 1);
    }

    #[test]
    fn a_failure_delays_the_next_attempt() {
        let side = SideChannel::new();
        assert!(side.wanted());
        assert!(!side.wanted(), "already opening");
        side.failed();
        assert!(!side.wanted() && !side.is_up() && !side.send(part(1)));
        side.reset();
        assert!(side.wanted());
    }
}
