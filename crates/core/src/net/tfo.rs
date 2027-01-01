//! `tfo: auto` uses TCP Fast Open only where it works. Some networks drop a SYN with data, or
//! everything that follows it, so each connection that sent one is watched until it got an answer.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Deserializer, de::Error};

use super::network_generation;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tfo {
    #[default]
    Off,
    On,
    Auto,
}

impl Tfo {
    pub fn enabled(self) -> bool {
        self != Self::Off
    }

    /// Clients choose for themselves, so a listener only has to offer it.
    pub fn for_listener(self) -> bool {
        match self {
            Self::Off => false,
            Self::On => true,
            Self::Auto => cfg!(any(target_os = "linux", target_os = "android")),
        }
    }
}

impl From<bool> for Tfo {
    fn from(on: bool) -> Self {
        if on { Self::On } else { Self::Off }
    }
}

impl<'de> Deserialize<'de> for Tfo {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Switch(bool),
            Word(String),
        }
        match Raw::deserialize(deserializer) {
            Ok(Raw::Switch(on)) => Ok(on.into()),
            Ok(Raw::Word(word)) if word == "auto" => Ok(Self::Auto),
            _ => Err(D::Error::custom("tfo must be true, false or auto")),
        }
    }
}

/// For the Fake-TCP of ADTP, which always finds out by itself where it works.
pub fn deserialize_tfo_switch<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    Tfo::deserialize(deserializer).map(Tfo::enabled)
}

/// How long a server is left alone after a failure, doubled each time up to 32 times.
const PAUSE: Duration = Duration::from_secs(600);
/// Other connections do not wait for the result of a first try.
const TRY_TIME: Duration = Duration::from_secs(10);
/// The system repeats a SYN after one second, then without data.
const SYN_REPEAT: Duration = Duration::from_secs(1);
const MAX_SERVERS: usize = 512;

#[derive(Clone, Copy, Debug)]
enum State {
    Trying(Instant),
    Works,
    Blocked(Instant),
}

#[derive(Debug, Default)]
struct Servers {
    generation: u64,
    known: HashMap<IpAddr, (State, u32)>,
}

impl Servers {
    fn try_now(&mut self, server: IpAddr, generation: u64, now: Instant) -> bool {
        if self.generation != generation {
            self.generation = generation;
            self.known.clear();
        }
        let failures = match self.known.get(&server) {
            Some((State::Works, _)) => return true,
            Some((State::Blocked(until), _)) if now < *until => return false,
            Some((State::Trying(since), _)) if now < *since + TRY_TIME => return false,
            Some((_, failures)) => *failures,
            None => 0,
        };
        if self.known.len() >= MAX_SERVERS
            && !self.known.contains_key(&server)
            && let Some(&other) = self.known.keys().next()
        {
            self.known.remove(&other);
        }
        self.known.insert(server, (State::Trying(now), failures));
        true
    }

    fn settle(&mut self, server: IpAddr, generation: u64, verdict: Verdict, now: Instant) {
        if self.generation != generation {
            return;
        }
        let failures = self.known.get(&server).map_or(0, |(_, failures)| *failures);
        match verdict {
            Verdict::Works => {
                self.known.insert(server, (State::Works, 0));
            }
            Verdict::Blocked => {
                let until = now + PAUSE * (1 << failures.min(5));
                self.known
                    .insert(server, (State::Blocked(until), failures + 1));
            }
            Verdict::Unknown => {
                if let Some((state @ State::Trying(_), _)) = self.known.get_mut(&server) {
                    *state = State::Blocked(now);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", test)),
        allow(dead_code)
    )]
    Works,
    Blocked,
    /// It was not used, for example because there is no cookie yet.
    Unknown,
}

static SERVERS: LazyLock<Mutex<Servers>> = LazyLock::new(Mutex::default);

/// One connection with `tfo: auto`. A dial that is given up counts as blocked.
pub(super) struct Attempt {
    server: IpAddr,
    generation: u64,
    started: Instant,
    settled: bool,
}

impl Attempt {
    /// `None` if this connection should not use Fast Open.
    pub(super) fn start(server: IpAddr) -> Option<Self> {
        if !Tfo::Auto.for_listener() {
            return None;
        }
        let (generation, started) = (network_generation(), Instant::now());
        let allowed = SERVERS.lock().unwrap().try_now(server, generation, started);
        // Dropping an attempt takes the lock, so none may exist before it is allowed.
        allowed.then(|| Self {
            server,
            generation,
            started,
            settled: false,
        })
    }

    fn settle(&mut self, verdict: Verdict) {
        self.settled = true;
        if verdict == Verdict::Blocked {
            tracing::debug!(server = %self.server, "TCP Fast Open does not work, pausing it");
        }
        SERVERS
            .lock()
            .unwrap()
            .settle(self.server, self.generation, verdict, Instant::now());
    }

    pub(super) fn failed(mut self) {
        self.settle(Verdict::Unknown);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn connected(mut self, stream: &tokio::net::TcpStream) {
        use std::os::fd::AsFd;
        let Some(info) = linux::Info::read(stream.as_fd()) else {
            return self.settle(Verdict::Unknown);
        };
        // Only with a cookie the handshake waits for the first data.
        if info.state != linux::SYN_SENT {
            return self.settle(if info.repeats > 0 {
                Verdict::Blocked
            } else {
                Verdict::Unknown
            });
        }
        match stream.as_fd().try_clone_to_owned() {
            Ok(socket) => {
                tokio::spawn(linux::watch(self, socket));
            }
            Err(_) => self.settle(Verdict::Unknown),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(super) fn connected(mut self, _: &tokio::net::TcpStream) {
        self.settle(Verdict::Unknown);
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.settled {
            self.settle(if self.started.elapsed() > SYN_REPEAT {
                Verdict::Blocked
            } else {
                Verdict::Unknown
            });
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use super::{Attempt, SYN_REPEAT, Verdict};
    use std::{
        os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        time::{Duration, Instant},
    };

    pub(super) const SYN_SENT: u8 = 2;
    const INTERVAL: Duration = Duration::from_millis(200);
    /// The repeated SYN has been answered by then, if it can be.
    const ANSWER_TIME: Duration = Duration::from_millis(2500);
    /// Some protocols connect before they have data.
    const IDLE_TIME: Duration = Duration::from_secs(10);

    /// The part of `struct tcp_info` that is needed. `libc` lacks the newer fields.
    #[derive(Clone, Copy, Debug, Default)]
    pub(super) struct Info {
        pub(super) state: u8,
        unacked: u32,
        pub(super) repeats: u32,
        received: u64,
    }

    impl Info {
        pub(super) fn read(socket: BorrowedFd<'_>) -> Option<Self> {
            let mut raw = [0u8; 136];
            let mut len = raw.len() as libc::socklen_t;
            // SAFETY: the buffer and its length are valid for the call.
            let rc = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_INFO,
                    raw.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            if rc != 0 || (len as usize) < raw.len() {
                return None;
            }
            let word = |at: usize| u32::from_ne_bytes(raw[at..at + 4].try_into().unwrap());
            Some(Self {
                state: raw[0],
                unacked: word(24),
                repeats: word(100),
                received: u64::from_ne_bytes(raw[128..].try_into().unwrap()),
            })
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Step {
        Wait,
        Settle(Verdict),
        /// Nothing got through at all, so nobody should wait for this connection.
        Abort,
    }

    /// `sent` is how long ago the first data was seen.
    fn judge(info: Info, sent: Option<Duration>) -> Step {
        let Some(sent) = sent else {
            return Step::Wait;
        };
        if info.received > 0 {
            return Step::Settle(if info.repeats > 0 && sent > SYN_REPEAT / 2 {
                Verdict::Blocked
            } else {
                Verdict::Works
            });
        }
        match info.state {
            _ if sent < ANSWER_TIME && info.state != CLOSED => Step::Wait,
            SYN_SENT => Step::Abort,
            _ => Step::Settle(Verdict::Blocked),
        }
    }

    const CLOSED: u8 = 7;

    pub(super) async fn watch(mut attempt: Attempt, socket: OwnedFd) {
        let begin = Instant::now();
        let mut sent = None;
        loop {
            tokio::time::sleep(INTERVAL).await;
            let Some(info) = Info::read(socket.as_fd()) else {
                return attempt.settle(Verdict::Unknown);
            };
            if sent.is_none() && (info.state != SYN_SENT || info.unacked > 0) {
                sent = Some(Instant::now());
            }
            if sent.is_none() && (begin.elapsed() > IDLE_TIME || info.state == CLOSED) {
                return attempt.settle(Verdict::Unknown);
            }
            match judge(info, sent.map(|at| at.elapsed())) {
                Step::Wait => {}
                Step::Settle(verdict) => return attempt.settle(verdict),
                Step::Abort => {
                    // SAFETY: the socket is open.
                    unsafe { libc::shutdown(socket.as_raw_fd(), libc::SHUT_RDWR) };
                    return attempt.settle(Verdict::Blocked);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn an_answer_or_its_absence_decides() {
            let info = |state, repeats, received| Info {
                state,
                unacked: 1,
                repeats,
                received,
            };
            let ms = |ms| Some(Duration::from_millis(ms));
            for (sample, sent, step) in [
                (info(SYN_SENT, 0, 0), None, Step::Wait),
                (info(SYN_SENT, 0, 0), ms(400), Step::Wait),
                (info(1, 0, 90), ms(200), Step::Settle(Verdict::Works)),
                (info(1, 1, 90), ms(1200), Step::Settle(Verdict::Blocked)),
                (info(SYN_SENT, 2, 0), ms(2600), Step::Abort),
                (info(1, 3, 0), ms(2600), Step::Settle(Verdict::Blocked)),
                (info(CLOSED, 0, 0), ms(200), Step::Settle(Verdict::Blocked)),
            ] {
                assert_eq!(judge(sample, sent), step, "{sample:?} {sent:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_switches_and_auto() {
        let parse = |text: &str| serde_json::from_str::<Tfo>(text).ok();
        assert_eq!(parse("true"), Some(Tfo::On));
        assert_eq!(parse("false"), Some(Tfo::Off));
        assert_eq!(parse("\"auto\""), Some(Tfo::Auto));
        assert_eq!(parse("\"yes\""), None);
        assert_eq!(parse("1"), None);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_refused_attempt_changes_nothing() {
        let server: IpAddr = "192.0.2.77".parse().unwrap();
        let first = Attempt::start(server).unwrap();
        assert!(Attempt::start(server).is_none());
        first.failed();
        assert!(Attempt::start(server).is_some());
    }

    #[test]
    fn a_blocked_server_is_left_alone_until_the_pause_or_a_new_network() {
        let server: IpAddr = "192.0.2.1".parse().unwrap();
        let (mut servers, now) = (Servers::default(), Instant::now());
        assert!(servers.try_now(server, 0, now));
        assert!(!servers.try_now(server, 0, now), "one try at a time");
        servers.settle(server, 0, Verdict::Unknown, now);
        assert!(servers.try_now(server, 0, now), "it was not used");
        servers.settle(server, 0, Verdict::Works, now);
        assert!(servers.try_now(server, 0, now) && servers.try_now(server, 0, now));

        servers.settle(server, 0, Verdict::Blocked, now);
        assert!(!servers.try_now(server, 0, now + PAUSE / 2));
        assert!(servers.try_now(server, 0, now + PAUSE));
        servers.settle(server, 0, Verdict::Blocked, now + PAUSE);
        assert!(
            !servers.try_now(server, 0, now + PAUSE * 2),
            "twice as long"
        );
        assert!(servers.try_now(server, 1, now + PAUSE * 2));

        servers.settle(server, 0, Verdict::Blocked, now);
        servers.settle(server, 1, Verdict::Works, now);
        assert!(
            servers.try_now(server, 1, now),
            "the old network does not count"
        );
    }
}
